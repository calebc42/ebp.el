;;; ebp-wire-test.el --- W1 conformance suite for ebp.el -*- lexical-binding: t; -*-

;;; Commentary:

;; Driven by the ebp submodule's conformance corpus (SPEC 24.5-24.6):
;; - the 9.3 HMAC known-answer vector, recomputed from scratch;
;; - every goldens/wire fixture decoded at whole/1-octet/7-octet chunk
;;   sizes with the manifest's expected outcome (positive fixtures must
;;   yield the expected messages; negative fixtures the expected error);
;; - encoder byte syntax, including the UTF-8 byte-count rule;
;; - envelope classification and handshake params against contract.json.

;;; Code:

(require 'ert)
(require 'ebp-wire)
(require 'ebp)
(require 'ebp-sqlite) ; these tests inspect the default backend
(require 'ebp-test-common)

(defconst ebp-test--root
  (expand-file-name ".." (file-name-directory
                          (or load-file-name buffer-file-name)))
  "ebp.el checkout root.")

(defconst ebp-test--ebp
  (file-truename
   (or (getenv "EBP_SPEC_DIR")
       (expand-file-name "../ebp" ebp-test--root)))
  "Canonical EBP specification checkout: contract and conformance goldens.")

(defun ebp-test--read-bytes (path)
  "Unibyte contents of PATH."
  (with-temp-buffer
    (set-buffer-multibyte nil)
    (insert-file-contents-literally path)
    (buffer-string)))

(defun ebp-test--read-json (path)
  "Parse the JSON file at PATH into alists/lists."
  (json-parse-string (with-temp-buffer
                       (insert-file-contents path)
                       (buffer-string))
                     :object-type 'alist :array-type 'list
                     :null-object :null :false-object :false))

(defun ebp-test--json-equal (a b)
  "Structural JSON equality over parsed alist/list values (SPEC 4.3-ish).
Alists compare as unordered member sets; lists as ordered arrays."
  (cond
   ((and (consp a) (consp (car-safe a)) (consp b) (consp (car-safe b)))
    (and (= (length a) (length b))
         (cl-every (lambda (pair)
                     (let ((other (assq (car pair) b)))
                       (and other (ebp-test--json-equal (cdr pair) (cdr other)))))
                   a)))
   ((and (listp a) (listp b)) ; arrays (or the ambiguous empty {}/[])
    (and (= (length a) (length b))
         (cl-every #'ebp-test--json-equal a b)))
   ((and (numberp a) (numberp b)) (= a b))
   (t (equal a b))))

;;;; SPEC 9.3 known-answer vector

(ert-deftest ebp-test-kat-proofs ()
  "The 9.3 KAT reproduces exactly, from token decode through both proofs."
  (let ((token (ebp-decode-pairing-token "AAECAwQFBgcICQoLDA0ODw"))
        (pid "101112131415161718191a1b1c1d1e1f")
        (cn "202122232425262728292a2b2c2d2e2f")
        (sn "303132333435363738393a3b3c3d3e3f"))
    (should (equal (ebp-client-proof token pid cn sn)
                   (concat "a76f9e392582c990ef08858fe6974032"
                           "3499ab87566d9b4e6f99a246bdd024a6")))
    (should (equal (ebp-server-proof token pid cn sn)
                   (concat "ca1c37bcb735442fb979127a07fc41d2"
                           "a15ea0fcf58ae1ffa4bf06edc0bdfdcc")))
    (should (ebp-verify-server-proof
             (ebp-server-proof token pid cn sn) token pid cn sn))
    (should-not (ebp-verify-server-proof
                 (ebp-client-proof token pid cn sn) token pid cn sn))))

;;;; Wire fixtures (SPEC 24.5: varied chunk sizes; 24.6 items 1-3)

(defconst ebp-test--error-map
  '(("close" . ebp-frame-close)
    ("incomplete-frame" . ebp-frame-incomplete)
    ("parse-error" . ebp-parse-error)
    ("invalid-request" . ebp-invalid-request)))

(defun ebp-test--chunkings (bytes)
  `(("whole" . (,bytes))
    ("1-octet" . ,(cl-loop for i below (length bytes)
                           collect (substring bytes i (1+ i))))
    ("7-octet" . ,(cl-loop for i below (length bytes) by 7
                           collect (substring bytes i
                                              (min (+ i 7) (length bytes)))))))

(defun ebp-test--run-fixture (bytes)
  "Feed BYTES through a fresh decoder; return (messages . nil) or (nil . err)."
  (condition-case err
      (let ((dec (ebp-make-decoder)) (msgs '()))
        (cons (progn
                (setq msgs (ebp-decoder-feed dec bytes))
                (ebp-decoder-finish dec)
                msgs)
              nil))
    ((ebp-frame-close ebp-frame-incomplete ebp-parse-error ebp-invalid-request)
     (cons nil (car err)))))

(defun ebp-test--run-fixture-chunked (chunks)
  (condition-case err
      (let ((dec (ebp-make-decoder)) (msgs '()))
        (dolist (c chunks) (setq msgs (nconc msgs (ebp-decoder-feed dec c))))
        (ebp-decoder-finish dec)
        (cons msgs nil))
    ((ebp-frame-close ebp-frame-incomplete ebp-parse-error ebp-invalid-request)
     (cons nil (car err)))))

(defconst ebp-test--claims-strict-framing t
  "Non-nil when this endpoint owes every SPEC 6.2 receiver duty itself.

SPEC 24.5 lets a Golden scope its expectation to a role, because SPEC 6.2
scopes several receiver duties by role and an Emacs endpoint MAY elect the
delegation clause — in which case a duplicate-member or over-deep body it
handed to a host library is silently accepted instead of refused, and the
manifest's expectation is unproducible.  This endpoint does NOT elect it:
`ebp-make-decoder' is our own framing and JSON-model receiver, not
jsonrpc.el's, so we are held to the Companion-strength expectation on every
fixture.  A fork that delegates flips this to nil and gets SPEC 24.5's
excused-role obligation instead — a bounded terminal reaction — rather than
skipping the vector.")

(ert-deftest ebp-test-wire-goldens ()
  "Every ebp/goldens/wire fixture behaves per its manifest entry, at
whole, 1-octet, and 7-octet transport-read chunk sizes."
  (let* ((manifest (ebp-test--read-json
                    (expand-file-name "goldens/wire/manifest.json"
                                      ebp-test--ebp))))
    (dolist (fx (alist-get 'fixtures manifest))
      (let* ((file (alist-get 'file fx))
             (bytes (ebp-test--read-bytes
                     (expand-file-name (concat "goldens/wire/" file)
                                       ebp-test--ebp)))
             (kind (alist-get 'kind fx)))
        (dolist (chunking (ebp-test--chunkings bytes))
          (pcase-let ((`(,msgs . ,err)
                       (ebp-test--run-fixture-chunked (cdr chunking))))
            (if (equal kind "positive")
                (let ((expected (alist-get 'expect_messages fx)))
                  (should-not err)
                  (should (= (length msgs) (length expected)))
                  (cl-loop for m in msgs for e in expected
                           do (should (ebp-test--json-equal m e))))
              (let* ((want (cdr (assoc (alist-get 'expect_error fx)
                                       ebp-test--error-map)))
                     (roles (append (alist-get 'roles fx) nil))
                     (normative (or (null roles) (member "emacs" roles))))
                (if (or normative ebp-test--claims-strict-framing)
                    (should (eq err want))
                  ;; SPEC 24.5: an excused role still owes a bounded terminal
                  ;; reaction — the stream left synchronized or closed, and no
                  ;; application effect. Never a skipped vector.
                  (should (or err (<= (length msgs) 1))))))))))))

(ert-deftest ebp-test-utf8-byte-count-fixture ()
  "SPEC 24.6 item 1: the UTF-8 fixture's Content-Length differs from its
character count, and our encoder reproduces the octet count exactly."
  (let* ((bytes (ebp-test--read-bytes
                 (expand-file-name "goldens/wire/03-utf8-length.bin"
                                   ebp-test--ebp)))
         (header-end (+ (string-search "\r\n\r\n" bytes) 4))
         (declared (progn
                     (string-match "Content-Length: \\([0-9]+\\)" bytes)
                     (string-to-number (match-string 1 bytes))))
         (body-bytes (substring bytes header-end))
         (body-text (decode-coding-string body-bytes 'utf-8)))
    (should (= declared (length body-bytes)))
    (should-not (= declared (length body-text)))
    ;; Encoder: re-framing the decoded text reproduces the same octet count.
    (let ((reframed (ebp-encode-frame body-text)))
      (should (equal reframed bytes)))))

;;;; Framing fuzz (SPEC 6.2, 4.1): the outcome set is closed

;; Every test above pins a fault someone thought of to the outcome SPEC
;; 6.2 assigns it.  This section asks the question none of them can: is
;; there a FIFTH outcome?  Random mutations of valid frames are fed to a
;; fresh decoder, and the only thing asserted is closure — every input ends
;; in a list of decoded messages or one of the four spec'd signals, never a
;; raw Lisp error, never a hang.  The generator is seeded, so a failure
;; reproduces; the failing input is printed as a unibyte literal.

(defconst ebp-test--fuzz-iterations 1500
  "Mutations per fuzz test; a few seconds under `emacs --batch'.")

(defun ebp-test--fuzz-seeds ()
  "Valid unibyte frame streams to mutate: every goldens/wire fixture plus
every frames.golden body framed by this encoder."
  (let ((seeds '()))
    (dolist (file (directory-files
                   (expand-file-name "goldens/wire" ebp-test--ebp) t "\\.bin\\'"))
      (push (with-temp-buffer
              (set-buffer-multibyte nil)
              (insert-file-contents-literally file)
              (buffer-string))
            seeds))
    (with-temp-buffer
      (insert-file-contents (expand-file-name "goldens/frames.golden" ebp-test--ebp))
      (dolist (line (split-string (buffer-string) "\n" t))
        (when (string-match "\\`[0-9][0-9] \\(.*\\)\\'" line)
          (push (ebp-encode-frame (match-string 1 line)) seeds))))
    (dolist (s seeds) (should-not (multibyte-string-p s)))
    seeds))

(defun ebp-test--fuzz-byte ()
  "A random octet biased toward the characters framing cares about."
  (pcase (random 6)
    (0 (let ((hot "\r\n: {}[]\",\\0123456789")) (aref hot (random (length hot)))))
    (1 (random 32))                     ; control octets
    (2 (+ 128 (random 128)))            ; non-ASCII, mostly invalid UTF-8
    (_ (random 256))))

(defun ebp-test--fuzz-mutate (bytes)
  "One random structural or byte-level mutation of unibyte BYTES."
  (let* ((n (length bytes))
         (i (if (> n 0) (random n) 0))
         (j (if (> n 0) (random n) 0))
         (out
          (pcase (random 9)
            (0 (if (zerop n) bytes       ; flip one octet
                 (concat (substring bytes 0 i) (unibyte-string (ebp-test--fuzz-byte))
                         (substring bytes (1+ i)))))
            (1 (concat (substring bytes 0 i) (unibyte-string (ebp-test--fuzz-byte))
                       (substring bytes i)))             ; insert one octet
            (2 (if (zerop n) bytes                        ; delete one octet
                 (concat (substring bytes 0 i) (substring bytes (1+ i)))))
            (3 (substring bytes 0 i))                     ; truncate
            (4 (concat (substring bytes 0 (max i j))      ; duplicate a span
                       (substring bytes (min i j) (max i j))
                       (substring bytes (max i j))))
            (5 (concat (substring bytes 0 i) "\r\n\r\n" (substring bytes i)))
            (6 (concat (substring bytes 0 i)              ; a second header line
                       (unibyte-string ?\r ?\n) "Content-Length: "
                       (number-to-string (random 5000000)) (substring bytes i)))
            (7 (concat bytes bytes))                      ; two frames, pipelined
            (_ (let ((k (random 4)))                      ; several mutations
                 (dotimes (_ k) (setq bytes (ebp-test--fuzz-mutate bytes)))
                 bytes)))))
    (should-not (multibyte-string-p out))
    out))

(defun ebp-test--fuzz-chunks (bytes)
  "Split BYTES at random points, so partial-frame retention is exercised."
  (let ((chunks '()) (i 0) (n (length bytes)))
    (while (< i n)
      (let ((end (min n (+ i 1 (random 40)))))
        (push (substring bytes i end) chunks)
        (setq i end)))
    (nreverse chunks)))

(defconst ebp-test--fuzz-outcomes
  '(ebp-frame-close ebp-frame-incomplete ebp-parse-error ebp-invalid-request)
  "SPEC 6.2's complete receiver outcome set, besides decoding.")

(defun ebp-test--fuzz-outcome (chunks)
  "Feed CHUNKS to a fresh decoder; return `ok', a spec'd signal symbol, or
\(unexpected . ERR) for anything else."
  (condition-case err
      (let ((dec (ebp-make-decoder)))
        (dolist (c chunks) (ebp-decoder-feed dec c))
        (ebp-decoder-finish dec)
        'ok)
    (error (if (memq (car err) ebp-test--fuzz-outcomes)
               (car err)
             (cons 'unexpected err)))))

(ert-deftest ebp-test-fuzz-decoder-outcomes-are-closed ()
  "SPEC 6.2: for arbitrary input the receiver reaches exactly one of five
terminal outcomes — decoded messages or the four signals — never a raw
Lisp error.  Also: feeding the same bytes whole and in random chunks
yields the same outcome (partial-frame retention is invisible)."
  (random "ebp-fuzz-decoder")
  (let ((seeds (ebp-test--fuzz-seeds)))
    (dotimes (k ebp-test--fuzz-iterations)
      (let* ((input (ebp-test--fuzz-mutate (nth (random (length seeds)) seeds)))
             (whole (ebp-test--fuzz-outcome (list input)))
             (chunked (ebp-test--fuzz-outcome (ebp-test--fuzz-chunks input))))
        (when (or (consp whole) (consp chunked) (not (eq whole chunked)))
          (ert-fail (format "iteration %d: whole=%S chunked=%S input=%S"
                            k whole chunked input)))))))

(ert-deftest ebp-test-fuzz-decoder-is-deterministic-and-exact ()
  "A valid frame stream decodes to the same messages whole and chunked,
and a frame's declared length is honored exactly: appending octets after
a complete frame never alters the messages decoded before them."
  (random "ebp-fuzz-exact")
  (let ((seeds (ebp-test--fuzz-seeds)))
    (dotimes (_ 200)
      (let* ((bytes (nth (random (length seeds)) seeds))
             (whole (ebp-test--run-fixture bytes))
             (chunked (ebp-test--run-fixture-chunked (ebp-test--fuzz-chunks bytes))))
        (should (equal whole chunked))
        (when (car whole)
          ;; Trailing garbage after a complete stream: the earlier
          ;; messages still decode, whatever happens to the tail.
          (let* ((tail (ebp-test--fuzz-mutate (unibyte-string ?x)))
                 (dec (ebp-make-decoder))
                 (got (condition-case nil
                          (prog1 (ebp-decoder-feed dec (concat bytes tail))
                            (ebp-decoder-finish dec))
                        ((ebp-frame-close ebp-frame-incomplete ebp-parse-error
                                          ebp-invalid-request)
                         'faulted))))
            (unless (eq got 'faulted)
              (should (equal (seq-take got (length (car whole))) (car whole))))))))))

(ert-deftest ebp-test-fuzz-body-codecs-are-closed-and-agree ()
  "SPEC 4.1: for arbitrary body text both codecs reach `ebp-parse-error',
`ebp-invalid-request', or a value — never a raw Lisp error — and they
reach the SAME outcome, since `ebp--parse-checked' is their one rulebook."
  (random "ebp-fuzz-bodies")
  (let ((bodies (with-temp-buffer
                  (insert-file-contents
                   (expand-file-name "goldens/frames.golden" ebp-test--ebp))
                  (cl-loop for line in (split-string (buffer-string) "\n" t)
                           when (string-match "\\`[0-9][0-9] \\(.*\\)\\'" line)
                           collect (encode-coding-string (match-string 1 line) 'utf-8)))))
    (dotimes (k ebp-test--fuzz-iterations)
      (let* ((input (ebp-test--fuzz-mutate (nth (random (length bodies)) bodies)))
             (outcome (lambda (fn)
                        (condition-case err
                            (progn (funcall fn input) 'ok)
                          (error (if (memq (car err) '(ebp-parse-error ebp-invalid-request))
                                     (car err)
                                   (cons 'unexpected err))))))
             (alist (funcall outcome #'ebp--parse-body))
             (plist (funcall outcome #'ebp--parse-message)))
        (when (or (consp alist) (consp plist) (not (eq alist plist)))
          (ert-fail (format "iteration %d: alist=%S plist=%S input=%S"
                            k alist plist input)))))))

;;;; Encoder syntax (SPEC 6.1)

(ert-deftest ebp-test-encoder-syntax ()
  (let ((frame (ebp-encode-frame "{}")))
    (should (equal frame "Content-Length: 2\r\n\r\n{}")))
  ;; Non-ASCII: length is octets, not characters — 9 characters, 10 octets.
  (let ((frame (ebp-encode-frame "{\"a\":\"é\"}")))
    (should (string-prefix-p "Content-Length: 10\r\n\r\n" frame))))

(ert-deftest ebp-test-over-deep-body-is-parse-error ()
  "SPEC 4.5: a body nesting past 64 containers is a parse error, refused
before the recursive parser can run."
  (let ((deep (concat (apply #'concat (make-list 65 "{\"a\":"))
                      "1" (make-string 65 ?}))))
    (should-error (ebp-decoder-feed (ebp-make-decoder) (ebp-encode-frame deep))
                  :type 'ebp-parse-error))
  ;; Exactly 64 containers is within the limit and decodes.
  (let ((ok (concat (apply #'concat (make-list 64 "{\"a\":"))
                    "1" (make-string 64 ?}))))
    (should (ebp-decoder-feed (ebp-make-decoder) (ebp-encode-frame ok)))))

;;;; Envelope (SPEC 7)

(ert-deftest ebp-test-envelope-classification ()
  (should (eq (ebp-message-class
               '((jsonrpc . "2.0") (id . "r1") (method . "session.ready")
                 (params . nil)))
              'request))
  (should (eq (ebp-message-class
               '((jsonrpc . "2.0") (method . "state.changed") (params . nil)))
              'notification))
  (should (eq (ebp-message-class '((jsonrpc . "2.0") (id . "r1") (result . nil)))
              'response))
  (should-not (ebp-message-class '((jsonrpc . "1.0") (method . "x"))))
  (should-not (ebp-message-class '((jsonrpc . "2.0") (id . "r1")
                                   (result . nil) (error . nil)))))

(ert-deftest ebp-test-request-id-grammar ()
  "SPEC 7.2 (amendments #34/#80): string identifiers 1..64 octets, or
safe integers; null and fractional numbers never."
  (should (ebp-valid-request-id-p "r1"))
  (should (ebp-valid-request-id-p (make-string 64 ?a)))
  (should-not (ebp-valid-request-id-p (make-string 65 ?a)))
  (should-not (ebp-valid-request-id-p ""))
  (should (ebp-valid-request-id-p 7))
  (should-not (ebp-valid-request-id-p 7.0))
  (should-not (ebp-valid-request-id-p nil)))

;;;; Handshake params against contract.json (format 10)

(ert-deftest ebp-test-handshake-params-match-contract ()
  "Builder output carries exactly the contract's required params."
  (let* ((contract (ebp-test--read-json
                    (expand-file-name "contract.json" ebp-test--ebp)))
         (methods (alist-get 'methods contract))
         (needed (lambda (m)
                   (alist-get 'required
                              (alist-get 'params (alist-get m methods)))))
         (keys (lambda (plist)
                 (cl-loop for (k _) on plist by #'cddr
                          collect (substring (symbol-name k) 1))))
         (token (ebp-decode-pairing-token "AAECAwQFBgcICQoLDA0ODw"))
         (hello (ebp-hello-params "test-client" "0.0.1"
                                  "101112131415161718191a1b1c1d1e1f"
                                  "202122232425262728292a2b2c2d2e2f" '()))
         (auth (ebp-auth-params "101112131415161718191a1b1c1d1e1f"
                                "202122232425262728292a2b2c2d2e2f"
                                "303132333435363738393a3b3c3d3e3f" token)))
    (should (null (cl-set-exclusive-or (funcall keys hello)
                                       (funcall needed 'session\.hello)
                                       :test #'equal)))
    (should (null (cl-set-exclusive-or (funcall keys auth)
                                       (funcall needed 'auth\.response)
                                       :test #'equal)))
    (should (ebp-valid-proof-p (plist-get auth :client_proof)))))

;;;; The granted gate (SPEC 24.2) and its contract pin

(ert-deftest ebp-test-method-capability-table-matches-contract ()
  "`ebp--method-capabilities' ≡ the contract's gated Emacs-sender methods.
Both directions, like Kotlin's `methodRegistryMatchesContract': every
unconditionally gated emacs/either-sender method appears with the
contract's capability, and nothing else appears.  `core' rows are
ungated by definition; `core-or-surface-capability' (surface.update)
is namespace-conditional and deliberately outside a method-level
table — asserted here so its absence stays a decision, not drift."
  (let* ((contract (ebp-test--read-json
                    (expand-file-name "contract.json" ebp-test--ebp)))
         (methods (alist-get 'methods contract))
         (expected
          (cl-loop for (m . row) in methods
                   for sender = (alist-get 'sender row)
                   for cap = (alist-get 'capability row)
                   when (and (member sender '("emacs" "either"))
                             (not (member cap '("core"
                                                "core-or-surface-capability"))))
                   collect (cons m cap))))
    (should (equal "core-or-surface-capability"
                   (alist-get 'capability
                              (alist-get 'surface\.update methods))))
    (should (null (cl-set-exclusive-or expected ebp--method-capabilities
                                       :test #'equal)))))

(ert-deftest ebp-test-granted-gate-refuses-ungranted-sends ()
  "Gated methods signal `ebp-ungranted' unless the welcome granted them.
Fail closed pre-welcome; core methods never gate; the gate sits in the
notify funnel ahead of any wire write."
  (let ((client (ebp-client-create
                 :receipt-file (make-temp-file "ebp-gate-test"))))
    ;; Fail closed: nothing absorbed yet.
    (should-error (ebp-client--check-granted client 'theme\.set)
                  :type 'ebp-ungranted)
    (setf (ebp-client-granted client) ["theme"])
    (ebp-client--check-granted client 'theme\.set)      ; granted → no signal
    (ebp-client--check-granted client 'queue\.replay)   ; core → never gated
    (let ((err (should-error (ebp-client--check-granted client 'dialog\.show)
                             :type 'ebp-ungranted)))
      (should (equal (cdr err) '(dialog\.show "surfaces.dialog"))))
    ;; The funnel refuses before jsonrpc is ever reached.
    (cl-letf (((symbol-function 'jsonrpc-notify)
               (lambda (&rest _) (ert-fail "ungranted notify reached the wire"))))
      (should-error (ebp-client-notify client 'dialog\.show '(:dialog "d"))
                    :type 'ebp-ungranted))))

;;;; Duplicate members and nonce grammar

(ert-deftest ebp-test-duplicate-member-scan ()
  (should (ebp--duplicate-members-p "{\"a\":1,\"a\":2}"))
  ;; Semantic comparison: a is "a".
  (should (ebp--duplicate-members-p "{\"a\":1,\"\\u0061\":2}"))
  (should-not (ebp--duplicate-members-p "{\"a\":1,\"b\":{\"a\":2}}"))
  (should-not (ebp--duplicate-members-p "{\"a\":[{\"x\":1},{\"x\":2}]}"))
  (should-not (ebp--duplicate-members-p "{\"a\":\"a\",\"b\":\"a\"}")))

(ert-deftest ebp-test-nonce-generation ()
  (let ((n1 (ebp-generate-nonce)) (n2 (ebp-generate-nonce)))
    (should (ebp-valid-nonce-p n1))
    (should (ebp-valid-nonce-p n2))
    (should-not (equal n1 n2))))

;;;; Session state machine (SPEC 10.1, client view)

(ert-deftest ebp-test-session-transitions ()
  (let ((s 'connected))
    (dolist (step '((hello-sent . awaiting-nonce)
                    (nonce-received . challenged)
                    (auth-sent . awaiting-welcome)
                    (welcome-verified . syncing)
                    (ready-confirmed . ready)))
      (setq s (ebp-session-step s (car step)))
      (should (eq s (cdr step)))))
  ;; Illegal transitions return nil; close is always legal.
  (should-not (ebp-session-step 'connected 'welcome-verified))
  (should-not (ebp-session-step 'ready 'hello-sent))
  (should (eq (ebp-session-step 'ready 'close) 'closed))
  (should (eq (ebp-session-step 'connected 'close) 'closed)))

;;;; W3/W4: the jsonrpc-backed client against a scripted loopback companion

;; The client under test is the real `ebp-connect' live path (core
;; jsonrpc.el, decision log #2).  The scripted companion on the other end
;; of the loopback speaks through the reference encoder/decoder, so both
;; conformance layers exercise each other.

(defun ebp-test--start-companion (script &optional service family)
  "Loopback scripted companion; returns (:port P :received FN :stop FN).
SCRIPT is called with (MSG SEND) per decoded inbound message.  SERVICE
defaults to an ephemeral port; a number lets a restart bind the same port.
FAMILY `local' binds a Unix-domain socket at path SERVICE instead (SPEC
5.3); :port is then that path and :stop unlinks the socket file, which
Emacs leaves behind on `delete-process'."
  (let* ((received '())
         (decoders (make-hash-table :test #'eq))
         (filter
          (lambda (conn bytes)
            (let ((dec (or (gethash conn decoders)
                           (puthash conn (ebp-make-decoder) decoders))))
              (dolist (msg (ebp-decoder-feed dec bytes))
                (push msg received)
                (funcall script msg
                         (lambda (reply)
                           (process-send-string
                            conn
                            (ebp-encode-frame
                             (ebp--json-serialize reply)))))))))
         (server
          (apply #'make-network-process
                 :name "ebp-test-companion" :server t
                 :coding 'binary :noquery t :filter filter
                 (if (eq family 'local)
                     (list :family 'local :service service)
                   (list :host "127.0.0.1" :service (or service t)
                         :reuseaddr t)))))
    (list :port (if (eq family 'local)
                    service
                  (cadr (process-contact server)))
          :received (lambda () (reverse received))
          :stop (lambda ()
                  ;; A listening server process and each accepted connection
                  ;; are separate Emacs processes.  A Companion process death
                  ;; closes both; deleting only the listener would leave the
                  ;; established EBP session alive and would not test restart.
                  (maphash (lambda (connection _decoder)
                             (when (process-live-p connection)
                               (delete-process connection)))
                           decoders)
                  (when (process-live-p server)
                    (delete-process server))
                  (when (and (eq family 'local) (file-exists-p service))
                    (delete-file service))))))

(cl-defun ebp-test--reconnect-script (&key on-hello on-ready)
  "A conformant script that derives each proof from the live client nonce.
ON-HELLO receives that nonce and ON-READY runs after the barrier.  Unlike the
fixed KAT script, this witnesses SPEC 5.7's fresh handshake on every redial."
  (let (client-nonce)
    (lambda (msg send)
      (let* ((method (alist-get 'method msg))
             (id (alist-get 'id msg))
             (reply (lambda (result)
                      (funcall send `(:jsonrpc "2.0" :id ,id :result ,result)))))
        (pcase method
          ("session.hello"
           (setq client-nonce (alist-get 'client_nonce (alist-get 'params msg)))
           (when on-hello (funcall on-hello client-nonce))
           (funcall reply `(:server_nonce ,ebp-test--kat-sn)))
          ("auth.response"
           (let ((welcome (ebp-test--welcome-result)))
             (plist-put welcome :server_proof
                        (ebp-server-proof ebp-test--kat-token
                                          ebp-test--kat-pid
                                          client-nonce
                                          ebp-test--kat-sn))
             (funcall reply welcome)))
          ("queue.replay"
           (funcall reply '(:delivered 0 :rejected 0 :expired 0 :remaining 0
                            :blocked_by :null)))
          ("session.ready"
           (funcall reply ebp--empty-object)
           (when on-ready (funcall on-ready))))))))

(defun ebp-test--connect (port &rest extra)
  (apply #'ebp-connect "127.0.0.1" port
         :client-name "test-client" :client-version "0.0.1"
         :pairing-id ebp-test--kat-pid :token ebp-test--kat-token
         :wants '("theme") :client-nonce ebp-test--kat-cn
         ;; Tests never write the default user-emacs-directory receipts;
         ;; callers may override with their own :receipt-file first.
         (append extra (list :receipt-file
                             (make-temp-file "ebp-test-receipts")))))

(defmacro ebp-test--with-companion (spec &rest body)
  "Bind SPEC = (SERVER-VAR CLIENT-VAR SCRIPT &rest CONNECT-ARGS); cleanup after."
  (declare (indent 1))
  (pcase-let ((`(,server-var ,client-var ,script . ,connect-args) spec))
    `(let* ((,server-var (ebp-test--start-companion ,script))
            (,client-var (ebp-test--connect (plist-get ,server-var :port)
                                            ,@connect-args)))
       (unwind-protect (progn ,@body)
         (ignore-errors (ebp-client-close ,client-var 'test-done))
         (funcall (plist-get ,server-var :stop))))))

(ert-deftest ebp-test-client-handshake-to-ready ()
  "The full SPEC 10.3 barrier over a live loopback: hello, auth, replay,
ready — in order, with the KAT proof on the wire."
  (let ((ready nil))
    (ebp-test--with-companion
        (server client (ebp-test--kat-script)
                :ready-function (lambda (_c) (setq ready t)))
      (should (ebp-test--wait (lambda () ready)))
      (should (eq (ebp-client-state client) 'ready))
      (let ((methods (mapcar (lambda (m) (alist-get 'method m))
                             (funcall (plist-get server :received)))))
        (should (equal methods '("session.hello" "auth.response"
                                 "queue.replay" "session.ready"))))
      ;; The auth request carried the exact KAT client proof.
      (let ((auth (nth 1 (funcall (plist-get server :received)))))
        (should (equal (alist-get 'client_proof (alist-get 'params auth))
                       (ebp-client-proof ebp-test--kat-token ebp-test--kat-pid
                                         ebp-test--kat-cn ebp-test--kat-sn))))
      ;; Welcome absorption (jsonrpc parses arrays as vectors).
      (should (equal (ebp-client-granted client) ["theme"]))
      (should (= (plist-get (ebp-client-limits client) :max_frame_bytes)
                 4194304)))))

(ert-deftest ebp-test-session-superseded-stops-automatic-redial ()
  "SPEC 5.7: an explicit supersession stands the old endpoint down."
  (let ((client (ebp-client-create
                 :receipt-file (make-temp-file "ebp-superseded-receipts"))))
    (setf (ebp-client-state client) 'ready)
    (ebp-client--notification-dispatcher
     client nil 'session\.superseded ebp--empty-object)
    (should (eq (ebp-client-state client) 'closed))
    (should (equal (ebp-client-close-reason client) '(session-superseded)))
    (should (ebp-client-terminal-p client))
    (should-not (ebp-client-active-p client))
    (should-not (ebp-client-reconnect-timer client))))

(ert-deftest ebp-test-initially-unavailable-listener-redials-to-ready ()
  "The logical endpoint keeps dialing when Emacs starts before Companion."
  (let* ((probe (make-network-process
                 :name "ebp-test-port-probe" :server t :host "127.0.0.1"
                 :service t :reuseaddr t :noquery t))
         (port (cadr (process-contact probe)))
         (ready 0)
         server client)
    (delete-process probe)
    (unwind-protect
        (progn
          (setq client
                (ebp-connect
                 "127.0.0.1" port
                 :client-name "reconnect-test" :client-version "0.0.1"
                 :pairing-id ebp-test--kat-pid :token ebp-test--kat-token
                 :wants '("theme")
                 :receipt-file (make-temp-file "ebp-redial-receipts")
                 :reconnect-initial-delay 0.2 :reconnect-max-delay 0.3
                 :ready-function (lambda (_client) (cl-incf ready))))
          ;; `make-network-process' may return an asynchronous connector;
          ;; its sentinel establishes unavailability a moment later.
          (should (ebp-test--wait
                   (lambda () (eq (ebp-client-state client) 'closed))))
          (should (ebp-client-active-p client))
          (should (ebp-client-reconnect-timer client))
          (setq server (ebp-test--start-companion
                        (ebp-test--reconnect-script) port))
          (should (ebp-test--wait (lambda () (eq ready 1))))
          (should (eq (ebp-client-state client) 'ready))
          (should (= (ebp-client-reconnect-attempt client) 0)))
      (when client (ignore-errors (ebp-client-close client 'test-done)))
      (when server (funcall (plist-get server :stop))))))

(ert-deftest ebp-test-companion-restart-redials-same-client ()
  "A Companion-only restart performs a fresh handshake without Emacs restart."
  (let ((ready 0) (nonces '()) server-1 server-2 client port)
    (unwind-protect
        (progn
          (setq server-1
                (ebp-test--start-companion
                 (ebp-test--reconnect-script
                  :on-hello (lambda (nonce) (push nonce nonces))
                  :on-ready (lambda () (cl-incf ready))))
                port (plist-get server-1 :port)
                client
                (ebp-connect
                 "127.0.0.1" port
                 :client-name "reconnect-test" :client-version "0.0.1"
                 :pairing-id ebp-test--kat-pid :token ebp-test--kat-token
                 :wants '("theme")
                 :receipt-file (make-temp-file "ebp-restart-receipts")
                 :reconnect-initial-delay 0.05 :reconnect-max-delay 0.1))
          (should (ebp-test--wait (lambda () (and (= ready 1)
                                                   (eq (ebp-client-state client)
                                                       'ready)))))
          (funcall (plist-get server-1 :stop))
          (setq server-1 nil)
          (should (ebp-test--wait
                   (lambda () (eq (ebp-client-state client) 'closed))))
          (should (ebp-client-active-p client))
          (setq server-2
                (ebp-test--start-companion
                 (ebp-test--reconnect-script
                  :on-hello (lambda (nonce) (push nonce nonces))
                  :on-ready (lambda () (cl-incf ready)))
                 port))
          (should (ebp-test--wait (lambda () (and (= ready 2)
                                                   (eq (ebp-client-state client)
                                                       'ready)))))
          (should (= (length nonces) 2))
          (should-not (equal (car nonces) (cadr nonces)))
          (should-not (ebp-client-terminal-p client)))
      (when client (ignore-errors (ebp-client-close client 'test-done)))
      (when server-1 (funcall (plist-get server-1 :stop)))
      (when server-2 (funcall (plist-get server-2 :stop))))))

(ert-deftest ebp-test-client-rejects-bad-server-proof ()
  "SPEC 9.3: Emacs MUST verify server_proof before trusting the welcome."
  (ebp-test--with-companion
      (server client
              (ebp-test--kat-script
               :welcome-fn
               (lambda (w)
                 (plist-put (copy-sequence w) :server_proof
                            (ebp-client-proof ebp-test--kat-token
                                              ebp-test--kat-pid
                                              ebp-test--kat-cn
                                              ebp-test--kat-sn)))))
    (should (ebp-test--wait
             (lambda () (eq (ebp-client-state client) 'closed))))
    (should (equal (ebp-client-close-reason client) '(server-proof-invalid)))))

(ert-deftest ebp-test-client-rejects-incomplete-welcome ()
  "SPEC 10.2: the welcome MUST contain the required members."
  (ebp-test--with-companion
      (server client
              (ebp-test--kat-script
               :welcome-fn (lambda (_w) (ebp-test--welcome-result nil :limits))))
    (should (ebp-test--wait
             (lambda () (eq (ebp-client-state client) 'closed))))
    (should (equal (ebp-client-close-reason client) '(welcome-incomplete)))))

(ert-deftest ebp-test-welcome-surface-profile-shape ()
  "SPEC 10.2 profile arrays are present, distinct, and extension-aware."
  (let ((valid (plist-get (ebp-test--welcome-result) :surface_profiles)))
    (should (ebp--valid-surface-profiles-p valid ["theme"]))
    (should-not
     (ebp--valid-surface-profiles-p
      '(:app (:node_types ["text"] :builtins [] :features [])) []))
    (should-not
     (ebp--valid-surface-profiles-p
      '(:app (:node_types ["text" "text"] :builtins [] :features []
              :extensions [])) []))
    (should-not
     (ebp--valid-surface-profiles-p
      '(:app (:node_types ["text"] :builtins [] :features []
              :extensions ["material3"])) []))
    (should-not (ebp--valid-surface-profiles-p
                 valid ["theme" "surfaces.dialog"]))))

(ert-deftest ebp-test-client-rejects-malformed-surface-profile ()
  "A profile omitting the EBP 3 extensions array cannot reach READY."
  (ebp-test--with-companion
      (server client
              (ebp-test--kat-script
               :welcome-fn
               (lambda (welcome)
                 (plist-put
                  (copy-sequence welcome) :surface_profiles
                  '(:app (:node_types ["text"] :builtins []
                          :features []))))))
    (should (ebp-test--wait
             (lambda () (eq (ebp-client-state client) 'closed))))
    (should (equal (ebp-client-close-reason client)
                   '(surface-profiles-invalid)))))

(ert-deftest ebp-test-client-answers-unknown-request ()
  "SPEC 7.3: an unknown request receives -32601 — hand-rolled, because
jsonrpc.el's default is fail-open (kit section 3)."
  (ebp-test--with-companion
      (server client
              (ebp-test--kat-script
               :after-ready
               (lambda (send)
                 (funcall send `(:jsonrpc "2.0" :id 99 :method "no.such"
                                 :params ,ebp--empty-object)))))
    (should (ebp-test--wait
             (lambda ()
               (cl-find-if (lambda (m)
                             (and (equal (alist-get 'id m) 99)
                                  (alist-get 'error m)))
                           (funcall (plist-get server :received))))))
    (let ((response (cl-find-if (lambda (m) (equal (alist-get 'id m) 99))
                                (funcall (plist-get server :received)))))
      (should (= (alist-get 'code (alist-get 'error response)) -32601)))
    (should (eq (ebp-client-state client) 'ready))))

(ert-deftest ebp-test-client-handler-registry ()
  "Registered handlers answer inbound requests through the library's
reply path; params arrive as plists."
  (let ((seen nil))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :after-ready
                 (lambda (send)
                   (funcall send
                            '(:jsonrpc "2.0" :id 100 :method "event.action"
                              :params (:event_id "00112233445566778899aabbccddeeff"
                                       :action "demo.tap"
                                       :occurred_at_ms 1784700000000))))))
      (ebp-client-register-handler
       client "event.action"
       (lambda (_c params)
         (setq seen (plist-get params :action))
         '(:status "accepted")))
      (should (ebp-test--wait
               (lambda ()
                 (cl-find-if (lambda (m)
                               (and (equal (alist-get 'id m) 100)
                                    (alist-get 'result m)))
                             (funcall (plist-get server :received))))))
      (should (equal seen "demo.tap"))
      (let ((response (cl-find-if (lambda (m) (equal (alist-get 'id m) 100))
                                  (funcall (plist-get server :received)))))
        (should (equal (alist-get 'status (alist-get 'result response))
                       "accepted"))))))

(ert-deftest ebp-test-client-surface-revisions-above-floors ()
  "SPEC 10.3 step 3 + 13.1 over the live path: pushes climb past reported
floors (including tombstones) and absorb applied/stale results."
  (let ((ready nil) (statuses '()))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :welcome-fn
                 (lambda (_w)
                   (ebp-test--welcome-result
                    nil nil '(:app:main (:revision 41 :present t)
                              :app:old (:revision 9 :present :false))))
                 :surface-fn
                 (lambda (m)
                   (let ((rev (alist-get 'revision (alist-get 'params m))))
                     (if (= rev 43)
                         '(:status "stale" :revision 50 :present t)
                       `(:status "applied" :revision ,rev :present t)))))
                :ready-function (lambda (_c) (setq ready t)))
      (should (ebp-test--wait (lambda () ready)))
      (let ((record (lambda (status _err) (push status statuses))))
        ;; First push climbs past the welcome floor.
        (should (= (ebp-client-surface-update client "app:main"
                                              '(:t "text" :text "hi")
                                              :callback record)
                   42))
        ;; The tombstoned surface's floor is honored on reuse.
        (should (= (ebp-client-surface-update client "app:old"
                                              '(:t "text" :text "back")
                                              :callback record)
                   10))
        ;; In-flight pushes still get newer revisions; this one draws the
        ;; scripted stale at 50.
        (should (= (ebp-client-surface-update client "app:main"
                                              '(:t "text" :text "again")
                                              :callback record)
                   43))
        (should (ebp-test--wait (lambda () (= (length statuses) 3))))
        (should (equal (sort (copy-sequence statuses) #'string<)
                       '("applied" "applied" "stale")))
        ;; The stale result absorbed the Companion's floor (SPEC 13.2).
        (should (= (ebp-client-surface-update client "app:main"
                                              '(:t "text" :text "newest"))
                   51))))))

(ert-deftest ebp-test-client-surface-remove-is-revisioned ()
  "SPEC 13.3: removal claims a fresh revision like any mutation."
  (let ((ready nil) (status nil))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :welcome-fn
                 (lambda (_w)
                   (ebp-test--welcome-result
                    nil nil '(:app:main (:revision 41 :present t)))))
                :ready-function (lambda (_c) (setq ready t)))
      (should (ebp-test--wait (lambda () ready)))
      (should (= (ebp-client-surface-remove
                  client "app:main"
                  :callback (lambda (s _e) (setq status s)))
                 42))
      (should (ebp-test--wait (lambda () status)))
      (should (equal status "applied"))
      (let ((remove (cl-find-if
                     (lambda (m) (equal (alist-get 'method m) "surface.remove"))
                     (funcall (plist-get server :received)))))
        (should (= (alist-get 'revision (alist-get 'params remove)) 42))
        (should-not (assq 'spec (alist-get 'params remove))))
      ;; Recreating the surface climbs past the tombstone.
      (should (= (ebp-client-surface-update client "app:main"
                                            '(:t "text" :text "reborn"))
                 43)))))

;;;; Amendment #194: the surface data document (SPEC 13.8)

(ert-deftest ebp-test-client-surface-data-is-revisioned ()
  "SPEC 13.8.4: a data patch claims a fresh revision like any mutation,
carries only its ops, and absorbs applied and stale results (13.2)."
  (let ((ready nil) (statuses '()))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :welcome-fn
                 (lambda (w)
                   (plist-put w :granted ["theme" "data.model"])
                   (plist-put w :surfaces '(:app:main (:revision 41 :present t))))
                 :data-fn
                 (lambda (m)
                   (let ((rev (alist-get 'revision (alist-get 'params m))))
                     (if (= rev 43)
                         '(:status "stale" :revision 50 :present t)
                       `(:status "applied" :revision ,rev :present t)))))
                :ready-function (lambda (_c) (setq ready t)))
      (should (ebp-test--wait (lambda () ready)))
      (let ((record (lambda (status _err) (push status statuses))))
        ;; The snapshot carries its document.
        (should (= (ebp-client-surface-update
                    client "app:main" '(:t "text" :bind (:text "/title"))
                    :data '(:title "hi") :callback record)
                   42))
        ;; A patch is the next revision and carries only its ops.
        (should (= (ebp-client-surface-data
                    client "app:main"
                    '((:op "set" :path "/title" :value "again")
                      (:op "remove" :path "/draft"))
                    :callback record)
                   43))
        (should (ebp-test--wait (lambda () (= (length statuses) 2))))
        (should (equal (sort (copy-sequence statuses) #'string<)
                       '("applied" "stale")))
        (let* ((received (funcall (plist-get server :received)))
               (update (cl-find-if
                        (lambda (m) (equal (alist-get 'method m) "surface.update"))
                        received))
               (patch (cl-find-if
                       (lambda (m) (equal (alist-get 'method m) "surface.data"))
                       received))
               (params (alist-get 'params patch)))
          (should (equal (alist-get 'title (alist-get 'data (alist-get 'params update)))
                         "hi"))
          (should (= (alist-get 'revision params) 43))
          (should-not (assq 'spec params))
          (should (equal (mapcar (lambda (op) (alist-get 'op op))
                                 (append (alist-get 'ops params) nil))
                         '("set" "remove"))))
        ;; The stale result absorbed the Companion's floor (SPEC 13.2).
        (should (= (ebp-client-surface-data
                    client "app:main" '((:op "set" :path "/title" :value "newest")))
                   51))))))

(ert-deftest ebp-test-client-surface-data-requires-the-grant ()
  "SPEC 12 rule 3 / 13.8.3: without `data.model' a patch is refused before
any revision is reserved or any frame is built."
  (let ((client (ebp-client-create
                 :receipt-file (make-temp-file "ebp-data-gate"))))
    (should-error (ebp-client-surface-data
                   client "app:main" '((:op "set" :path "/a" :value 1)))
                  :type 'ebp-ungranted)))

;;;; W5: the event.action server and state.changed (SPEC 14)

(defun ebp-test--event-params (event-id &optional action)
  `(:event_id ,event-id
    :action ,(or action "demo.count")
    :surface "app:main" :revision_seen 41
    :occurred_at_ms 1784700000000))

(defun ebp-test--send-event (send id event-id &optional action)
  (funcall send `(:jsonrpc "2.0" :id ,id :method "event.action"
                  :params ,(ebp-test--event-params event-id action))))

(defun ebp-test--response-for (server id)
  (cl-find-if (lambda (m) (and (equal (alist-get 'id m) id)
                               (or (alist-get 'result m) (alist-get 'error m))))
              (funcall (plist-get server :received))))

(ert-deftest ebp-test-inbound-fails-closed-before-auth ()
  "SPEC 10.1/7.3: before the welcome is verified every inbound request
receives 1200 not-authenticated — even a registered or unknown one — and
every notification is dropped, with no handler run.  `syncing' (replay)
and `ready' dispatch normally."
  (let* ((ran nil)
         (params (ebp-test--event-params "00112233445566778899aabbccddeeff"))
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts")))
         (dispatch-code
          (lambda (method)
            (condition-case err
                (progn (ebp-client--request-dispatcher client nil method params)
                       nil)
              (jsonrpc-error (alist-get 'jsonrpc-error-code (cdr err)))))))
    ;; Spy handlers replace the endpoint's real SPEC 14 servers.
    (ebp-client-register-handler client "event.action"
                                 (lambda (_c _p) (setq ran t) '(:status "accepted")))
    (ebp-client-register-handler client "state.changed"
                                 (lambda (_c _p) (setq ran t)))
    (dolist (state '(connected awaiting-nonce challenged awaiting-welcome))
      (setf (ebp-client-state client) state)
      (setq ran nil)
      ;; A registered request fails closed with 1200, handler untouched.
      (should (equal (funcall dispatch-code 'event.action) 1200))
      (should-not ran)
      ;; An unknown request is 1200 too — not -32601 (SPEC 10.1).
      (should (equal (funcall dispatch-code 'no.such) 1200))
      ;; A notification is dropped silently.
      (ebp-client--notification-dispatcher client nil 'state.changed params)
      (should-not ran))
    (dolist (state '(syncing ready))
      (setf (ebp-client-state client) state)
      (setq ran nil)
      (ebp-client--request-dispatcher client nil 'event.action params)
      (should ran)
      (setq ran nil)
      (ebp-client--notification-dispatcher client nil 'state.changed params)
      (should ran))))

(ert-deftest ebp-test-event-action-statuses-and-duplicates ()
  "SPEC 14.4: accepted commits a receipt; a repeated EventId returns
duplicate without repeating the effect; unregistered actions reject."
  (let ((runs 0))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :after-ready
                 (lambda (send)
                   (ebp-test--send-event send 200 (make-string 32 ?a))
                   (ebp-test--send-event send 201 (make-string 32 ?a))
                   (ebp-test--send-event send 202 (make-string 32 ?b)
                                         "no.handler"))))
      (ebp-client-register-action
       client "demo.count"
       (lambda (_c _params) (cl-incf runs) 'accepted))
      (should (ebp-test--wait (lambda () (ebp-test--response-for server 202))))
      (should (equal (alist-get 'status (alist-get 'result
                                                   (ebp-test--response-for server 200)))
                     "accepted"))
      (should (equal (alist-get 'status (alist-get 'result
                                                   (ebp-test--response-for server 201)))
                     "duplicate"))
      (should (= runs 1))
      (should (equal (alist-get 'status (alist-get 'result
                                                   (ebp-test--response-for server 202)))
                     "rejected")))))

(ert-deftest ebp-test-event-action-duplicate-after-restart ()
  "SPEC 24.6 item 9: duplicate delivery after Emacs restart returns
duplicate from the durable receipt store, without the handler running."
  (let* ((directory (make-temp-file "ebp-test-restart-" t))
         (receipt-file (expand-file-name "receipts.sqlite" directory))
         (event-id (make-string 32 ?c))
         (runs 0))
    (unwind-protect
        (progn
          ;; First life: accept and durably commit.
          (ebp-test--with-companion
              (server client
                      (ebp-test--kat-script
                       :after-ready
                       (lambda (send) (ebp-test--send-event send 300 event-id)))
                      :receipt-file receipt-file)
            (ebp-client-register-action
             client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
            (should (ebp-test--wait
                     (lambda () (ebp-test--response-for server 300)))))
          (should (= runs 1))
          ;; Second life: same receipt file, same EventId redelivered.
          (ebp-test--with-companion
              (server client
                      (ebp-test--kat-script
                       :after-ready
                       (lambda (send) (ebp-test--send-event send 301 event-id)))
                      :receipt-file receipt-file)
            (ebp-client-register-action
             client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
            (should (ebp-test--wait
                     (lambda () (ebp-test--response-for server 301))))
            (should (equal (alist-get 'status
                                      (alist-get 'result
                                                 (ebp-test--response-for server 301)))
                           "duplicate"))
            (should (= runs 1))))
      ;; `delete-directory' also takes the WAL sidecars with it.
      (delete-directory directory t))))

;;; The durable receipt store seam (SPEC 14.4), off the wire.

(defun ebp-test--store-client (&rest config)
  "Create a READY client for the receipt-store tests.
`ebp-client--force-replay-retry' only arms its SPEC 15.3 timer in READY,
which is the state a real `event.action' always arrives in."
  (let ((client (apply #'ebp-client-create config)))
    (setf (ebp-client-state client) 'ready)
    client))

(defun ebp-test--dispatch-code (client params)
  "The `jsonrpc-error' code `event.action' answers PARAMS with."
  (let ((err (should-error (ebp-client--handle-event-action client params)
                           :type 'jsonrpc-error)))
    (alist-get 'jsonrpc-error-code (cdr err))))

(defun ebp-test--write-legacy-receipts (file rows)
  "Write the shipped pre-v1 flat receipt store at FILE holding ROWS.
Each row is a cons (EVENT-ID . TS)."
  (let ((db (sqlite-open file)))
    (unwind-protect
        (progn
          (sqlite-execute
           db "CREATE TABLE receipts (event_id TEXT PRIMARY KEY, ts REAL)")
          (dolist (row rows)
            (sqlite-execute db "INSERT INTO receipts VALUES (?, ?)"
                            (list (car row) (cdr row)))))
      (sqlite-close db))))

(ert-deftest ebp-test-event-action-no-store-answers-1500-before-handler ()
  "No durable store, no commitment: SPEC 14.4's `accepted' is unreachable,
so `event.action' answers 1500 event-retry immediately after envelope
validation and the handler never runs."
  (let* ((runs 0)
         (client (ebp-test--store-client
                  :receipt-file "/nonexistent-ebp-dir/receipts"
                  :pairing-id ebp-test--kat-pid)))
    (unwind-protect
        (progn
          (should-not (ebp-client-store client))
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
          (should (equal 1500
                         (ebp-test--dispatch-code
                          client (ebp-test--event-params
                                  (make-string 32 ?a)))))
          (should (= runs 0))
          ;; SPEC 15.3: the replay that unpauses the pump was forced.
          (should (timerp (ebp-client-replay-retry-timer client))))
      (when-let* ((tm (ebp-client-replay-retry-timer client)))
        (cancel-timer tm)))))

(ert-deftest ebp-test-event-action-no-store-unregistered-action-also-retries ()
  "The intentional consequence of answering 1500 before the allowlist:
an unregistered action with no store is 1500, not `rejected'.  Rejection
is permanent; 1500 is the conservative answer while the store is down."
  (let ((client (ebp-test--store-client
                 :receipt-file "/nonexistent-ebp-dir/receipts"
                 :pairing-id ebp-test--kat-pid)))
    (unwind-protect
        (should (equal 1500
                       (ebp-test--dispatch-code
                        client (ebp-test--event-params
                                (make-string 32 ?a) "no.handler"))))
      (when-let* ((tm (ebp-client-replay-retry-timer client)))
        (cancel-timer tm)))))

(ert-deftest ebp-test-receipt-store-opens-zero-byte-file ()
  "Every fixture hands the client a `make-temp-file' path: a zero-byte
file is an EMPTY database that takes the create path, not an unversioned
stranger the store must refuse."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let ((file (make-temp-file "ebp-test-zero-byte-")))
    (unwind-protect
        (progn
          (should (= 0 (file-attribute-size (file-attributes file))))
          (let ((client (ebp-client-create :receipt-file file
                                           :pairing-id ebp-test--kat-pid)))
            (should (ebp-sqlite-store-p (ebp-client-store client)))
            (should (= ebp-sqlite-schema-version
                       (caar (sqlite-select
                              (ebp-sqlite-store-db
                               (ebp-client-store client))
                              "PRAGMA user_version"))))
            (ebp-client-close client 'test-done)))
      (dolist (f (list file (concat file "-wal") (concat file "-shm")))
        (when (file-exists-p f) (delete-file f))))))

(ert-deftest ebp-test-event-known-p-predicate ()
  "`ebp-client-event-known-p' answers the durable store and never signals:
nil with no store and nil for a malformed id are NOT proof of absence."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-known-p-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (event-id (make-string 32 ?a))
         (client (ebp-test--store-client :receipt-file file
                                         :pairing-id ebp-test--kat-pid)))
    (unwind-protect
        (progn
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) 'accepted))
          (should-not (ebp-client-event-known-p client event-id))
          (should (equal '(:status "accepted")
                         (ebp-client--handle-event-action
                          client (ebp-test--event-params event-id))))
          (should (ebp-client-event-known-p client event-id))
          (should-not (ebp-client-event-known-p client (make-string 32 ?b)))
          (should-not (ebp-client-event-known-p client "not-an-event-id"))
          (ebp-client-close client 'test-done)
          ;; Slot cleared by the close: no store, no knowledge.
          (should-not (ebp-client-store client))
          (should-not (ebp-client-event-known-p client event-id)))
      (ignore-errors (ebp-client-close client 'test-done))
      (delete-directory directory t))))

(ert-deftest ebp-test-unpaired-client-uses-synthetic-partition ()
  "A client with no pairing identity has no partition of its own, so its
receipts live in the synthetic all-zero one rather than some pairing's."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-unpaired-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (event-id (make-string 32 ?a))
         (runs 0)
         (client (ebp-test--store-client :receipt-file file)))
    (unwind-protect
        (progn
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
          (should (equal '(:status "accepted")
                         (ebp-client--handle-event-action
                          client (ebp-test--event-params event-id))))
          (should (ebp-store-known-p (ebp-client-store client)
                                     ebp--unpaired-partition event-id))
          (should (equal '(:status "duplicate")
                         (ebp-client--handle-event-action
                          client (ebp-test--event-params event-id))))
          (should (= runs 1)))
      (ignore-errors (ebp-client-close client 'test-done))
      (delete-directory directory t))))

(ert-deftest ebp-test-receipts-are-partitioned-by-pairing ()
  "SPEC 14.4 scopes EventId uniqueness to the pairing: one store file
serves two pairings, and the SAME id is a fresh event for the second."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-partitions-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (event-id (make-string 32 ?a))
         (client-a (ebp-test--store-client :receipt-file file
                                           :pairing-id (make-string 32 ?1)))
         (client-b (ebp-test--store-client :receipt-file file
                                           :pairing-id (make-string 32 ?2))))
    (unwind-protect
        (progn
          (dolist (c (list client-a client-b))
            (ebp-client-register-action
             c "demo.count" (lambda (_c _p) 'accepted)))
          (should (equal '(:status "accepted")
                         (ebp-client--handle-event-action
                          client-a (ebp-test--event-params event-id))))
          (should (equal '(:status "accepted")
                         (ebp-client--handle-event-action
                          client-b (ebp-test--event-params event-id))))
          (should (equal '(:status "duplicate")
                         (ebp-client--handle-event-action
                          client-a (ebp-test--event-params event-id)))))
      (ignore-errors (ebp-client-close client-a 'test-done))
      (ignore-errors (ebp-client-close client-b 'test-done))
      (delete-directory directory t))))

(ert-deftest ebp-test-legacy-receipt-file-migrates-on-create ()
  "The shipped pre-v1 flat receipt file becomes a current-version
partitioned store on the next `ebp-client-create', and its receipts keep
suppressing repeats."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-legacy-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (event-id (make-string 32 ?a))
         (runs 0))
    (unwind-protect
        (progn
          ;; A timestamp INSIDE the SPEC 14.4 retention window: the
          ;; store-open prune runs right after the migration, and a
          ;; genuinely old receipt is legitimately pruned then.
          (ebp-test--write-legacy-receipts
           file (list (cons event-id (float-time))))
          (let ((client (ebp-test--store-client
                         :receipt-file file
                         :pairing-id ebp-test--kat-pid)))
            (ebp-client-register-action
             client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
            (should (ebp-sqlite-store-p (ebp-client-store client)))
            (let ((db (ebp-sqlite-store-db (ebp-client-store client))))
              (should (= ebp-sqlite-schema-version
                         (caar (sqlite-select db "PRAGMA user_version"))))
              (should-not
               (sqlite-select
                db "SELECT name FROM sqlite_master
                     WHERE type = 'table' AND name = 'receipts'")))
            (should (ebp-client-event-known-p client event-id))
            (should (equal '(:status "duplicate")
                           (ebp-client--handle-event-action
                            client (ebp-test--event-params event-id))))
            (should (= runs 0))
            (ebp-client-close client 'test-done)))
      (delete-directory directory t))))

(ert-deftest ebp-test-store-failure-mid-session-maps-to-1500 ()
  "A store that fails after the session opened raises `ebp-store-error',
never a raw `sqlite-error': the dispatcher answers 1500 event-retry and
the handler does not run."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-midfail-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (runs 0)
         (client (ebp-test--store-client :receipt-file file
                                         :pairing-id ebp-test--kat-pid)))
    (unwind-protect
        (progn
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
          (ebp-sqlite--invalidate (ebp-client-store client))
          (should (equal 1500
                         (ebp-test--dispatch-code
                          client (ebp-test--event-params
                                  (make-string 32 ?a)))))
          (should (= runs 0))
          (should (timerp (ebp-client-replay-retry-timer client))))
      (when-let* ((tm (ebp-client-replay-retry-timer client)))
        (cancel-timer tm))
      (ignore-errors (ebp-client-close client 'test-done))
      (delete-directory directory t))))

(ert-deftest ebp-test-live-store-query-failure-maps-to-1500 ()
  "The other half of the mid-session failure: a LIVE handle whose query
fails.  The duplicate check has no transaction wrapper to convert for it,
so `ebp-sqlite' maps the `sqlite-error' itself — without that, a raw
`sqlite-error' escapes the dispatcher and jsonrpc.el answers -32603 with
no data.kind instead of the retryable 1500, and `ebp-client-event-known-p'
signals in defiance of its own docstring."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-livefail-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (event-id (make-string 32 ?a))
         (runs 0)
         (client (ebp-test--store-client :receipt-file file
                                         :pairing-id ebp-test--kat-pid)))
    (unwind-protect
        (progn
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
          (cl-letf (((symbol-function 'sqlite-select)
                     (lambda (&rest _)
                       (signal 'sqlite-error '("disk I/O error")))))
            (should (equal 1500
                           (ebp-test--dispatch-code
                            client (ebp-test--event-params event-id))))
            (should (= runs 0))
            (should (timerp (ebp-client-replay-retry-timer client)))
            ;; The predicate answers nil rather than signaling.
            (should-not (ebp-client-event-known-p client event-id)))
          ;; The store was not invalidated by the failed query.
          (should-not (ebp-sqlite-store-closed-p (ebp-client-store client)))
          (should-not (ebp-client-event-known-p client event-id)))
      (when-let* ((tm (ebp-client-replay-retry-timer client)))
        (cancel-timer tm))
      (ignore-errors (ebp-client-close client 'test-done))
      (delete-directory directory t))))

(ert-deftest ebp-test-accepted-never-leaves-without-committed-row ()
  "SPEC 14.4: no commitment, no `accepted'.  A commit that quietly fails
answers 1500 event-retry, and no receipt survives to suppress the retry."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-nocommit-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (event-id (make-string 32 ?a))
         (runs 0)
         (client (ebp-test--store-client :receipt-file file
                                         :pairing-id ebp-test--kat-pid)))
    (unwind-protect
        (progn
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
          (cl-letf (((symbol-function 'sqlite-commit) (lambda (_db) nil)))
            (should (equal 1500
                           (ebp-test--dispatch-code
                            client (ebp-test--event-params event-id)))))
          (should (= runs 1))
          (should-not (ebp-client-event-known-p client event-id)))
      (when-let* ((tm (ebp-client-replay-retry-timer client)))
        (cancel-timer tm))
      (ignore-errors (ebp-client-close client 'test-done))
      (delete-directory directory t))))

(ert-deftest ebp-test-event-action-malformed-is-invalid-params ()
  "SPEC 7.3: structurally invalid request params receive -32602."
  (ebp-test--with-companion
      (server client
              (ebp-test--kat-script
               :after-ready
               (lambda (send)
                 ;; Both surface and dialog context: exclusivity violated.
                 (funcall send '(:jsonrpc "2.0" :id 400 :method "event.action"
                                 :params (:event_id "00112233445566778899aabbccddeeff"
                                          :action "demo.count"
                                          :surface "app:main" :revision_seen 1
                                          :dialog_id "d1"
                                          :occurred_at_ms 1784700000000))))))
    (should (ebp-test--wait (lambda () (ebp-test--response-for server 400))))
    (should (= (alist-get 'code (alist-get 'error
                                           (ebp-test--response-for server 400)))
               -32602))))

(ert-deftest ebp-test-state-changed-adopt-and-reset ()
  "SPEC 14.6 + P1 #2: values adopt across old revisions; an explicit
reset at a higher revision supersedes; a later report reinstates."
  (let ((ready nil) (seen '()))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :welcome-fn
                 (lambda (_w) (ebp-test--welcome-result
                               nil nil '(:app:main (:revision 41 :present t))))
                 :after-ready
                 (lambda (send)
                   ;; Adopted: no reset history yet.
                   (funcall send '(:jsonrpc "2.0" :method "state.changed"
                                   :params (:surface "app:main" :revision_seen 41
                                            :id "title" :value "first")))))
                :ready-function (lambda (_c) (setq ready t))
                :state-changed-function
                (lambda (_c _s _r id value) (push (cons id value) seen)))
      (should (ebp-test--wait (lambda () (and ready seen))))
      (should (equal (ebp-client-input-value client "app:main" "title")
                     "first"))
      ;; Push revision 42 resetting the draft; a racing report against 41
      ;; must be discarded, one against 42 adopted (P1 #2).
      (ebp-client-surface-update client "app:main"
                                 '(:t "text_input" :id "title")
                                 :reset-input-ids '("title"))
      (ebp-client--handle-state-changed
       client '(:surface "app:main" :revision_seen 41
                :id "title" :value "raced-and-lost"))
      (should (equal (ebp-client-input-value client "app:main" "title")
                     "first"))
      (ebp-client--handle-state-changed
       client '(:surface "app:main" :revision_seen 42
                :id "title" :value "reinstated"))
      (should (equal (ebp-client-input-value client "app:main" "title")
                     "reinstated")))))

(ert-deftest ebp-test-locale-changed-is-stored-and-fanned-out ()
  "SPEC 20.1.2 (#197): the receiver stores the locale advice and runs
`locale-changed-functions'; nothing is dispatched or persisted, and the
welcome mirror lands through the same slot."
  (let* ((client (ebp-test--store-client))
         (seen nil)
         (advice '(:tag "de-DE" :hour_cycle "h23" :time_zone "Europe/Berlin")))
    (push (lambda (c plist) (push (cons c plist) seen))
          (ebp-client-locale-changed-functions client))
    (should (null (ebp-client-locale client)))
    (ebp-client--handle-locale-changed client advice)
    (should (equal (ebp-client-locale client) advice))
    (should (equal seen (list (cons client advice))))
    (ebp-client--handle-locale-changed
     client '(:tag "en-US" :hour_cycle "h12" :time_zone "America/Denver"))
    (should (equal (plist-get (ebp-client-locale client) :hour_cycle) "h12"))
    (should (equal (length seen) 2))))

(ert-deftest ebp-test-colors-changed-is-stored-and-fanned-out ()
  "SPEC 20.1.3 (#205): the receiver stores the device colors and runs
`colors-changed-functions'; nothing is dispatched or persisted, and the
welcome mirror lands through the same slot."
  (let* ((client (ebp-test--store-client))
         (seen nil)
         (colors '(:polarity "dark"
                   :light (:primary "#396286" :surface_container_low "#f1f4fa")
                   :dark (:primary "#b4c5ff" :surface_container_low "#1a1b20"))))
    (push (lambda (c plist) (push (cons c plist) seen))
          (ebp-client-colors-changed-functions client))
    (should (null (ebp-client-colors client)))
    (ebp-client--handle-colors-changed client colors)
    (should (equal (ebp-client-colors client) colors))
    (should (equal seen (list (cons client colors))))
    (ebp-client--handle-colors-changed
     client '(:polarity "light" :light (:primary "#396286") :dark (:primary "#b4c5ff")))
    (should (equal (plist-get (ebp-client-colors client) :polarity) "light"))
    (should (equal (length seen) 2))))

(ert-deftest ebp-test-reset-history-precedes-the-send ()
  "A8/H1: a send is NOT atomic with respect to our own state.
`process-send-string' on a frame large enough to fill the socket buffer
blocks in `send_process', which spins in `wait_reading_process_output'
\(emacs-30.1 src/process.c:6851), which runs `timer_check'
\(src/process.c:5434) — and jsonrpc.el dispatches inbound messages from
timers (jsonrpc.el:804-811).  So an inbound `state.changed' can be
handled re-entrantly INSIDE our own `surface.update' send, with
`jsonrpc--in-process-filter' nil, which is why the bug#60088 guard does
not cover it.

The reset history must therefore be recorded before the frame reaches
the wire.  Recorded after the send returns, the racing report finds no
reset for this revision and adopts a draft the snapshot supersedes
\(SPEC 14.6 / P1 #2).  See docs/RESEARCH-A8-2026-07-25.md."
  (let* ((client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts")))
         (raced nil))
    ;; The Companion has already reported a floor of 41, so the push below
    ;; claims 42 and its `reset_input_ids' supersedes any report against 41.
    (puthash "app:main" 41 (ebp-client-revisions client))
    (cl-letf (((symbol-function 'ebp-client--request)
               (lambda (c _method _params _callback &optional _timeout)
                 ;; The re-entrant dispatch, at the only moment it can
                 ;; occur: inside the send, before it has returned.
                 (setq raced t)
                 (ebp-client--handle-state-changed
                  c '(:surface "app:main" :revision_seen 41
                      :id "title" :value "raced-and-lost")))))
      (should (equal (ebp-client-surface-update
                      client "app:main" '(:t "text_input" :id "title")
                      :reset-input-ids '("title"))
                     42)))
    (should raced)
    (should-not (ebp-client-input-value client "app:main" "title"))
    ;; The reset is recorded once, against the revision actually sent.
    (should (equal (gethash "app:main" (ebp-client-reset-history client))
                   '((42 "title"))))))

(ert-deftest ebp-test-transport-coding-is-pinned ()
  "A8/3-c: `ebp-connect' pins `:coding utf-8-unix' and MUST keep doing so.
On Emacs 30.1, left unpinned, `undecided' latched `undecided-dos', stripping the CR
from the `\\r\\n\\r\\n' terminator; jsonrpc.el's header search
\(emacs-30.1 jsonrpc.el:740-744) matches a literal CRLF, so it never
fires.  There is no error, no close, and no diagnostic — the connection
simply never dispatches again, which is exactly the unbounded stall
amendment #91 ruled out as a conforming alternative.

Pairs with `ebp-test-live-socket-carries-non-ascii'.  Negative ambient-coding
behavior is version-specific; the pinned UTF-8 behavior is the contract."
  ;; Emacs 31 changed the unpinned `undecided' failure mode.  Keep the
  ;; portable invariant: the explicitly pinned path must decode and dispatch.
  (dolist (probe '((utf-8-unix . t)))
    (let* ((coding (car probe))
           (expect (cdr probe))
           (got nil)
           (server
            (make-network-process
             :name "ebp-pin-server" :server t :host "127.0.0.1"
             :service t :coding 'binary :noquery t
             :filter
             (lambda (conn _bytes)
               (let ((body "{\"jsonrpc\":\"2.0\",\"method\":\"probe.note\",\
\"params\":{\"n\":1}}"))
                 (process-send-string
                  conn (concat (format "Content-Length: %d\r\n\r\n"
                                       (string-bytes body))
                               body))))))
           (port (cadr (process-contact server)))
           (proc (make-network-process
                  :name "ebp-pin-client" :host "127.0.0.1" :service port
                  :noquery t :coding coding))
           (conn (make-instance 'jsonrpc-process-connection
                                :name "ebp-pin" :process proc
                                :notification-dispatcher
                                (lambda (_c m p) (push (list m p) got)))))
      (unwind-protect
          (progn
            (process-send-string proc "hi")
            (dotimes (_ 30) (accept-process-output nil 0.05))
            (should expect)
            (should (equal got '((probe.note (:n 1))))))
        (ignore-errors (delete-process proc))
        (ignore-errors (delete-process server))))))

;;;; W6: replay retries with bounded backoff (SPEC 10.3/15.3)

(ert-deftest ebp-test-replay-retry-until-drained ()
  "A blocked barrier replay still reaches READY (SPEC 10.3), then the
client retries with backoff until `remaining' drains (SPEC 15.3)."
  (let ((ready nil))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :replay-fn
                 (lambda (n)
                   (if (= n 1)
                       ;; The first replay stops on a transient error with
                       ;; two events still retained.
                       '(:delivered 1 :rejected 0 :expired 0 :remaining 2
                         :blocked_by "event-retry")
                     '(:delivered 2 :rejected 0 :expired 0 :remaining 0
                       :blocked_by :null))))
                :replay-retry-delay 0.15
                :ready-function (lambda (_c) (setq ready t)))
      ;; SPEC 10.3: the blocked replay concluded; READY is reached.
      (should (ebp-test--wait (lambda () ready)))
      (should (= (plist-get (ebp-client-replay-summary client) :remaining) 2))
      ;; The bounded-backoff retry drains the backlog.
      (should (ebp-test--wait
               (lambda ()
                 (= (plist-get (ebp-client-replay-summary client) :remaining)
                    0))))
      (let ((replays (cl-count-if
                      (lambda (m) (equal (alist-get 'method m) "queue.replay"))
                      (funcall (plist-get server :received)))))
        (should (= replays 2))))))

(ert-deftest ebp-test-errored-replay-still-reaches-ready ()
  "SPEC 10.3 (amendment #112): a replay concludes for the barrier on ANY
result, ANY JSON-RPC error, or local abandonment — and in every case
Emacs MUST proceed to `session.ready'.  An error here used to close the
connection, stranding a durable backlog behind a transport that never
came back and leaving SYNCING as the terminal state."
  (let ((ready nil))
    (ebp-test--with-companion
        (server client
                (lambda (msg send)
                  (let* ((method (alist-get 'method msg))
                         (id (alist-get 'id msg))
                         (reply (lambda (result)
                                  (funcall send `(:jsonrpc "2.0" :id ,id
                                                  :result ,result)))))
                    (pcase method
                      ("session.hello"
                       (funcall reply `(:server_nonce ,ebp-test--kat-sn)))
                      ("auth.response"
                       (funcall reply (ebp-test--welcome-result)))
                      ("queue.replay"
                       ;; SPEC 15.3's 1600 backlog-unavailable: transient,
                       ;; and the events stay durable on the Companion.
                       (funcall send `(:jsonrpc "2.0" :id ,id
                                       :error (:code 1600
                                               :message "backlog unavailable"
                                               :data (:kind "event-retry")))))
                      ("session.ready" (funcall reply ebp--empty-object)))))
                :replay-retry-delay 0.15
                :ready-function (lambda (_c) (setq ready t)))
      (should (ebp-test--wait (lambda () ready)))
      (should (eq (ebp-client-state client) 'ready))
      (let ((methods (mapcar (lambda (m) (alist-get 'method m))
                             (funcall (plist-get server :received)))))
        ;; The errored replay is followed by session.ready — and by exactly
        ;; one replay before READY, never a second (SPEC 10.3).
        (should (equal (seq-take methods 4)
                       '("session.hello" "auth.response"
                         "queue.replay" "session.ready"))))
      ;; Nothing is known about `remaining' after an error, so SPEC 15.3's
      ;; retry must still run rather than assume a drained backlog.
      (should (ebp-test--wait
               (lambda ()
                 (> (cl-count-if
                     (lambda (m) (equal (alist-get 'method m) "queue.replay"))
                     (funcall (plist-get server :received)))
                    1)))))))

(ert-deftest ebp-test-abandoned-request-is-cancelled-on-the-wire ()
  "SPEC 7.1/7.5 (amendment #112): a requester that stops waiting MUST send
`rpc.cancel' for that id before treating the request as concluded.
jsonrpc.el's timeout deletes the continuation and writes NOTHING to the
peer, so without this the Companion holds the request outstanding
forever and the id never concludes for SPEC 7.2."
  (let ((ready nil) (answered 'pending))
    (ebp-test--with-companion
        (server client
                ;; A companion that completes the handshake and then never
                ;; answers surface.update.
                (lambda (msg send)
                  (let* ((method (alist-get 'method msg))
                         (id (alist-get 'id msg))
                         (reply (lambda (result)
                                  (funcall send `(:jsonrpc "2.0" :id ,id
                                                  :result ,result)))))
                    (pcase method
                      ("session.hello"
                       (funcall reply `(:server_nonce ,ebp-test--kat-sn)))
                      ("auth.response"
                       (funcall reply (ebp-test--welcome-result)))
                      ("queue.replay"
                       (funcall reply '(:delivered 0 :rejected 0 :expired 0
                                        :remaining 0 :blocked_by :null)))
                      ("session.ready" (funcall reply ebp--empty-object)))))
                :ready-function (lambda (_c) (setq ready t)))
      (should (ebp-test--wait (lambda () ready)))
      ;; SPEC 13.1: a Surface ID carries its namespace; the persisted
      ;; revision floor refuses a bare name before anything is sent.
      (let ((ebp-request-timeout 0.3))
        (ebp-client-surface-update
         client "app:main" '(:type "text" :text "hi")
         :callback (lambda (status error)
                     (setq answered (list status error)))))
      ;; The local deadline expires: the callback sees the abandonment...
      (should (ebp-test--wait (lambda () (not (eq answered 'pending)))))
      (should (equal (plist-get (nth 1 answered) :code) -32000))
      ;; ...and the peer is told, with the id of the very request abandoned.
      (should (ebp-test--wait
               (lambda ()
                 (cl-find-if
                  (lambda (m) (equal (alist-get 'method m) "rpc.cancel"))
                  (funcall (plist-get server :received))))))
      (let* ((received (funcall (plist-get server :received)))
             (update (cl-find-if
                      (lambda (m) (equal (alist-get 'method m) "surface.update"))
                      received))
             (cancel (cl-find-if
                      (lambda (m) (equal (alist-get 'method m) "rpc.cancel"))
                      received)))
        (should (equal (alist-get 'id (alist-get 'params cancel))
                       (alist-get 'id update)))
        ;; SPEC 7.5: a cancellation is a notification, never a request.
        (should-not (alist-get 'id cancel))))))

(ert-deftest ebp-test-user-paced-timeout-floor ()
  "SPEC 7.1 (amendment #112): a requester MUST NOT apply a deadline under
60 seconds to the methods a responder holds pending user interaction —
`dialog.show' (SPEC 18.1) and `capability.invoke' (SPEC 20.2) — and
SHOULD apply none.  jsonrpc.el's 10 s default silently discards the
eventual answer, which for a dialog carrying `capture_fields' means a
submitted password is transmitted and then dropped."
  ;; No configured ceiling means no deadline at all, the SHOULD.
  (should (null (ebp-client--user-paced-timeout nil)))
  ;; A ceiling at or above the floor is honoured verbatim.
  (should (= 3600 (ebp-client--user-paced-timeout 3600)))
  (should (= 60 (ebp-client--user-paced-timeout 60)))
  ;; Anything under it is raised, not obeyed.
  (should (= 60 (ebp-client--user-paced-timeout 10)))
  (should (= 60 (ebp-client--user-paced-timeout 0.5)))
  ;; The defaults ship as "no deadline" for both user-paced methods.
  (should (null ebp-dialog-timeout))
  (should (null ebp-capability-timeout)))

(ert-deftest ebp-test-barrier-seam-and-kind-carrying-errors ()
  "SPEC 10.3 step 3: :before-replay-function pushes surfaces before the
replay on the wire; SPEC 8: a receipt-commit failure answers 1500 with
data.kind event-retry surviving jsonrpc.el's reply path."
  (let ((ready nil))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :after-ready
                 (lambda (send)
                   (ebp-test--send-event send 500 (make-string 32 ?d))))
                :receipt-file "/nonexistent-ebp-dir/receipts"
                :before-replay-function
                (lambda (c)
                  (ebp-client-surface-update c "app:pre"
                                             '(:t "text" :text "step 3")))
                :ready-function (lambda (_c) (setq ready t)))
      (ebp-client-register-action
       client "demo.count" (lambda (_c _p) 'accepted))
      (should (ebp-test--wait (lambda () ready)))
      ;; Step 3 before step 4, in wire order.
      (let ((methods (mapcar (lambda (m) (alist-get 'method m))
                             (funcall (plist-get server :received)))))
        (should (equal (cl-subseq methods 0 5)
                       '("session.hello" "auth.response" "surface.update"
                         "queue.replay" "session.ready"))))
      ;; The un-writable receipt file forces 1500 — with its kind intact.
      (should (ebp-test--wait (lambda () (ebp-test--response-for server 500))))
      (let ((err (alist-get 'error (ebp-test--response-for server 500))))
        (should (= (alist-get 'code err) 1500))
        (should (equal (alist-get 'kind (alist-get 'data err))
                       "event-retry"))))))

(ert-deftest ebp-test-negative-revision-seen-is-invalid ()
  "SPEC 14.4: revision_seen is a non-negative integer."
  (ebp-test--with-companion
      (server client
              (ebp-test--kat-script
               :after-ready
               (lambda (send)
                 (funcall send '(:jsonrpc "2.0" :id 501 :method "event.action"
                                 :params (:event_id "00112233445566778899aabbccddeeff"
                                          :action "demo.count"
                                          :surface "app:main" :revision_seen -1
                                          :occurred_at_ms 1784700000000))))))
    (ebp-client-register-action
     client "demo.count" (lambda (_c _p) 'accepted))
    (should (ebp-test--wait (lambda () (ebp-test--response-for server 501))))
    (should (= (alist-get 'code (alist-get 'error
                                           (ebp-test--response-for server 501)))
               -32602))))

;;;; Endpoint gaps closed after amendments #67-86 (2026-07-24)

(ert-deftest ebp-test-live-socket-carries-non-ascii ()
  "The live connection must decode a non-ASCII body.
`ebp-connect' pins `:coding utf-8-unix'.  `binary' looks right (SPEC 6
counts OCTETS) but was wrong under Emacs 30.1: jsonrpc.el's process buffer is
multibyte and `jsonrpc--process-filter' sizes the body with
`position-bytes', so a unibyte insert makes every octet >= 0x80 a
2-internal-byte raw char, the length arithmetic over-counts, and the
frame is silently dropped.  Emacs 31 fixed that negative probe; this test
guards exact Unicode delivery through the portable pinned path."
  ;; Emacs 31's jsonrpc.el also accepts the former `binary' failure probe.
  ;; The cross-version contract is exact delivery on the pinned UTF-8 path.
  (dolist (probe '((utf-8-unix . t)))
    (let* ((coding (car probe))
           (expect (cdr probe))
           (got nil)
           (server
            (make-network-process
             :name "ebp-coding-server" :server t :host "127.0.0.1"
             :service t :coding 'binary :noquery t
             :filter
             (lambda (conn _bytes)
               (let* ((body (encode-coding-string
                             "{\"jsonrpc\":\"2.0\",\"method\":\"probe.note\",\
\"params\":{\"text\":\"café\"}}"
                             'utf-8))
                      (frame (concat (format "Content-Length: %d\r\n\r\n"
                                             (length body))
                                     body)))
                 (process-send-string conn frame)))))
           (port (cadr (process-contact server)))
           (proc (make-network-process
                  :name "ebp-coding-client" :host "127.0.0.1" :service port
                  :noquery t :coding coding))
           (conn (make-instance 'jsonrpc-process-connection
                                :name "ebp-coding" :process proc
                                :notification-dispatcher
                                (lambda (_c m p) (push (list m p) got)))))
      (unwind-protect
          (progn
            (process-send-string proc "hi")
            (dotimes (_ 30) (accept-process-output nil 0.05))
            (should expect)
            (should (equal got '((probe.note (:text "café"))))))
        (ignore-errors (jsonrpc-shutdown conn))
        (ignore-errors (delete-process server))))))

(ert-deftest ebp-test-request-id-integer ()
  "SPEC 7.2 / amendments #34+#80: ids are strings or safe integers."
  (should (ebp-valid-request-id-p 1))
  (should (ebp-valid-request-id-p 0))
  (should (ebp-valid-request-id-p -3))
  (should (ebp-valid-request-id-p 9007199254740991))
  (should-not (ebp-valid-request-id-p 9007199254740992))
  (should-not (ebp-valid-request-id-p 1.5))
  (should-not (ebp-valid-request-id-p nil))
  (should (ebp-valid-request-id-p "req-1"))
  (should-not (ebp-valid-request-id-p ""))
  (should-not (ebp-valid-request-id-p (make-string 65 ?a))))

(ert-deftest ebp-test-theme-set-live-sentinels ()
  "theme.set params carry jsonrpc.el's sentinels; the reference
encoder's `:false'/`:null' are normalized, never sent (live-path bug)."
  (let* ((sent nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts"))))
    (cl-letf (((symbol-function 'ebp-client-notify)
               (lambda (_c method params) (setq sent (cons method params)))))
      ;; Default: follow-system omits :dark entirely (amendment #36).
      (ebp-client-theme-set client)
      (should (equal (cdr sent) '()))
      ;; :false and :json-false both normalize to :json-false.
      (ebp-client-theme-set client :dark :false)
      (should (equal (cdr sent) '(:dark :json-false)))
      (ebp-client-theme-set client :dark :json-false)
      (should (equal (cdr sent) '(:dark :json-false)))
      (ebp-client-theme-set client :dark t)
      (should (equal (cdr sent) '(:dark t)))
      ;; null mirrors clear as JSON null = elisp nil under jsonrpc.el.
      (ebp-client-theme-set client :colors 'null :syntax 'null)
      (should (equal (cdr sent) '(:colors nil :syntax nil)))
      ;; Every emitted shape must survive the live encoder.
      (dolist (params (list '(:dark :json-false) '(:colors nil :syntax nil)))
        (should (json-serialize params :false-object :json-false
                                :null-object nil))))
    (should-error (ebp-client-theme-set client :dark 'sideways))))

(ert-deftest ebp-test-edit-apply-editor-too-large ()
  "SPEC 19.4 / amendment #84: a splice past max_editor_bytes is refused
locally with a synthetic 1201 editor-too-large; nothing reaches the wire."
  (let* ((sent nil) (cb nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts"))))
    (setf (ebp-client-limits client) '(:max_editor_bytes 16))
    (puthash '("doc:1" . "body")
             (list :session (make-string 32 ?0) :seq 0 :text "seed" :cursor 0)
             (ebp-client-editors client))
    (cl-letf (((symbol-function 'ebp-client--request)
               (lambda (_c method params _cb &optional _t)
                 (push (cons method params) sent))))
      ;; 4 seed chars + 20 inserted + 2 JCS quotes = 26 > 16: refused.
      (ebp-client-edit-apply client "doc:1" "body" 4 0
                             (make-string 20 ?x)
                             :callback (lambda (status error)
                                         (setq cb (list status error))))
      (should-not sent)
      (should (null (car cb)))
      (should (= (plist-get (cadr cb) :code) 1201))
      (should (equal (plist-get (plist-get (cadr cb) :data) :reason)
                     "editor-too-large"))
      ;; A small splice is sent with the precomputed resulting length.
      (ebp-client-edit-apply client "doc:1" "body" 4 0 "+ok")
      (should (equal (caar sent) 'edit.apply))
      (should (= (plist-get (cdar sent) :len) 7)))))

(ert-deftest ebp-test-edit-apply-explicit-cursor ()
  "An explicit :cursor places the device caret, clamped to the result:
a requested insertion ends with the caret after the inserted text."
  (let* ((sent nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts"))))
    (puthash '("doc:1" . "body")
             (list :session (make-string 32 ?0) :seq 0
                   :text "0123456789" :cursor 4)
             (ebp-client-editors client))
    (cl-letf (((symbol-function 'ebp-client--request)
               (lambda (_c method params _cb &optional _t)
                 (push (cons method params) sent))))
      (ebp-client-edit-apply client "doc:1" "body" 4 0 "abc" :cursor 7)
      (should (= (plist-get (cdar sent) :cursor) 7))
      (ebp-client-edit-apply client "doc:1" "body" 4 0 "abc" :cursor 99)
      (should (= (plist-get (cdar sent) :cursor) 13)))))

(ert-deftest ebp-test-edit-apply-cursor-marker-arithmetic ()
  "SPEC 19.4: `cursor' PLACES the device caret, so an Emacs apply must
compute it from the device's last-known caret with marker arithmetic —
before the splice it stands still, inside it clamps to the splice end,
after it shifts by the length change — never end-of-our-own-splice,
which yanked the user's caret once per live-sync splice (D-1)."
  (let* ((sent nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts")))
         (seed (lambda (cursor)
                 (puthash '("doc:1" . "body")
                          (list :session (make-string 32 ?0) :seq 0
                                :text "0123456789" :cursor cursor)
                          (ebp-client-editors client))))
         (sent-cursor (lambda () (plist-get (cdar sent) :cursor))))
    (cl-letf (((symbol-function 'ebp-client--request)
               (lambda (_c method params _cb &optional _t)
                 (push (cons method params) sent))))
      ;; Caret BEFORE the splice [4,6): stands still.
      (funcall seed 2)
      (ebp-client-edit-apply client "doc:1" "body" 4 2 "abc")
      (should (= (funcall sent-cursor) 2))
      ;; Caret AT the splice start: the boundary is "before".
      (funcall seed 4)
      (ebp-client-edit-apply client "doc:1" "body" 4 2 "abc")
      (should (= (funcall sent-cursor) 4))
      ;; Caret INSIDE the replaced span: clamps to the splice end.
      (funcall seed 5)
      (ebp-client-edit-apply client "doc:1" "body" 4 2 "abc")
      (should (= (funcall sent-cursor) 7))
      ;; Caret AFTER the span: shifts by (length text) - del = +1.
      (funcall seed 9)
      (ebp-client-edit-apply client "doc:1" "body" 4 2 "abc")
      (should (= (funcall sent-cursor) 10))
      ;; Pure deletion, caret after: shifts left.
      (funcall seed 9)
      (ebp-client-edit-apply client "doc:1" "body" 4 2 "")
      (should (= (funcall sent-cursor) 7))
      ;; No caret ever reported (nil) and a hostile non-integer both
      ;; fall back to end-of-splice — arithmetic on a float would put a
      ;; float on our wire.
      (funcall seed nil)
      (ebp-client-edit-apply client "doc:1" "body" 4 2 "abc")
      (should (= (funcall sent-cursor) 7))
      (funcall seed 5.5)
      (ebp-client-edit-apply client "doc:1" "body" 4 2 "abc")
      (should (= (funcall sent-cursor) 7)))))

(ert-deftest ebp-test-edit-apply-cursor-chains-across-applies ()
  "The applied cursor is adopted as the next apply's base: without it a
burst of consecutive applies all compute against the pre-burst report
and drift.  A device delta's splice also refreshes the estimate — its
caret parks at its own splice end until the best-effort report lands."
  (let* ((sent nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts")))
         (session (make-string 32 ?0)))
    (puthash '("doc:1" . "body")
             (list :session session :seq 0 :text "0123456789" :cursor 9)
             (ebp-client-editors client))
    (cl-letf (((symbol-function 'ebp-client--request)
               (lambda (_c method params cb &optional _t)
                 (push (cons method params) sent)
                 ;; The Companion applies, winning seq.
                 (funcall cb (list :status "applied"
                                   :seq (plist-get params :seq))
                          nil))))
      ;; Splice [0,0)+"ab": caret 9 is after, shifts to 11 — and the
      ;; mirror adopts 11 as the new base.
      (ebp-client-edit-apply client "doc:1" "body" 0 0 "ab")
      (should (= (plist-get (cdar sent) :cursor) 11))
      (let ((ed (gethash '("doc:1" . "body") (ebp-client-editors client))))
        (should (= (plist-get ed :cursor) 11))
        (should (= (plist-get ed :seq) 1)))
      ;; Second apply in the burst computes against 11, not 9.
      (ebp-client-edit-apply client "doc:1" "body" 0 0 "cd")
      (should (= (plist-get (cdar sent) :cursor) 13)))
    ;; A device delta at seq 3 (current 2) would resync; at seq 3 =
    ;; current+1 it adopts — and parks the caret estimate at ITS splice
    ;; end, not wherever the last report left it.
    (ebp-client--handle-edit-delta
     client (list :document "doc:1" :editor_id "body" :session session
                  :seq 3 :start 0 :del 0 :text "!" :len 15))
    (let ((ed (gethash '("doc:1" . "body") (ebp-client-editors client))))
      (should (= (plist-get ed :seq) 3))
      (should (= (plist-get ed :cursor) 1)))))

(ert-deftest ebp-test-editor-golden-scalar-splices ()
  "SPEC 19.1/19.3: goldens/editor.golden replays through the delta mirror.
Positions and lengths count Unicode scalar values — Emacs chars — never
UTF-16 code units or graphemes; a refused splice resyncs once and leaves
the mirrored text untouched.  The same corpus drives validate.py's
reference reducer and the Companion's EditorGoldenReplayTest, so both
endpoints are pinned to identical splice arithmetic."
  (dolist (line (split-string
                 (let ((coding-system-for-read 'utf-8))
                   (with-temp-buffer
                     (insert-file-contents
                      (expand-file-name "goldens/editor.golden" ebp-test--ebp))
                     (buffer-string)))
                 "\n" t))
    (let* ((case (json-parse-string
                  (substring line (1+ (string-match " " line)))
                  :object-type 'plist :array-type 'list))
           (client (ebp-client-create
                    :receipt-file (make-temp-file "ebp-test-receipts")))
           (session (make-string 32 ?0))
           (resyncs 0) (seq 0))
      (cl-letf (((symbol-function 'ebp-client-edit-resync)
                 (lambda (&rest _) (cl-incf resyncs))))
        (ebp-client--handle-edit-open
         client (list :document "doc:golden" :editor_id "body"
                      :session session :seq 0
                      :text (plist-get case :text) :cursor 0))
        (dolist (op (plist-get case :ops))
          (ebp-client--handle-edit-delta
           client (list :document "doc:golden" :editor_id "body"
                        :session session :seq (1+ seq)
                        :start (plist-get op :start)
                        :del (plist-get op :del)
                        :text (plist-get op :text)
                        :len (plist-get op :len)))
          (when (eq (plist-get op :applies) t) (cl-incf seq)))
        (should (equal (ebp-client-editor-text client "doc:golden" "body")
                       (plist-get case :final)))
        ;; `length' on an Emacs string counts chars = scalar values.
        (should (= (length (plist-get case :final))
                   (plist-get case :scalars)))
        (should (= resyncs
                   (cl-count-if (lambda (op)
                                  (not (eq (plist-get op :applies) t)))
                                (plist-get case :ops))))))))

(ert-deftest ebp-test-triggers-set-when-gate ()
  "SPEC 21.3 (amendments #75, #90): a `when' type must be advertised in
device.state_types; predicate-only time.window is always authorable; an
offending trigger is OMITTED per trigger — the rest are still sent — and
the omission is surfaced, never silent."
  (let* ((sent nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts"))))
    (setf (ebp-client-device client) '(:state_types ["screen"]))
    (should (equal (ebp-client-device-state-types client) '("screen")))
    (cl-letf (((symbol-function 'ebp-client--request)
               (lambda (_c method params _cb &optional _t)
                 (push (cons method params) sent))))
      ;; Advertised and predicate-only types pass untouched.
      (ebp-client-triggers-set
       client (vector '(:id "t1" :type "battery.level"
                        :when [(:type "screen" :state "off")
                               (:type "time.window" :after "22:00")])))
      (should (= (length (plist-get (cdar sent) :triggers)) 1))
      ;; An unadvertised type omits ONLY that trigger; the rest still go,
      ;; and the omission reaches the caller.
      (let (told)
        (ebp-client-triggers-set
         client
         (vector '(:id "keep" :type "battery.level")
                 '(:id "drop" :type "battery.level" :when [(:type "power")]))
         :omitted-function (lambda (om) (setq told om)))
        (let ((triggers (plist-get (cdar sent) :triggers)))
          (should (= (length triggers) 1))
          (should (equal (plist-get (aref triggers 0) :id) "keep")))
        (should (= (length told) 1))
        (should (equal (plist-get (car told) :id) "drop")))
      ;; With no :omitted-function the omission still surfaces (a warning),
      ;; never a silent drop.
      (let ((warned nil))
        (cl-letf (((symbol-function 'display-warning)
                   (lambda (&rest _) (setq warned t))))
          (ebp-client-triggers-set
           client (vector '(:id "d" :type "battery.level"
                            :when [(:type "power")]))))
        (should warned)
        (should (= (length (plist-get (cdar sent) :triggers)) 0))))))

(ert-deftest ebp-test-forget-pairing ()
  "SPEC 9.1 / amendment #72: local pairing removal erases THIS pairing's
partition of the durable receipt store, clears the session mirrors, and
scrubs the token.  The store file itself survives — it is shared and
partitioned, not this pairing's private file."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((directory (make-temp-file "ebp-test-forget-" t))
         (file (expand-file-name "receipts.sqlite" directory))
         (partition (make-string 32 ?1))
         (event-id (make-string 32 ?c))
         (client (ebp-client-create
                  :receipt-file file
                  :token "AAECAwQFBgcICQoLDA0ODw"
                  :pairing-id partition)))
    (unwind-protect
        (progn
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) 'accepted))
          (should (equal '(:status "accepted")
                         (ebp-client--handle-event-action
                          client (ebp-test--event-params event-id))))
          (should (ebp-client-event-known-p client event-id))
          (should (ebp-client-forget-pairing client))
          (should (eq (ebp-client-state client) 'closed))
          (should-not (ebp-client-store client))
          (should-not (plist-get (ebp-client-config client) :token))
          ;; The file remains; the partition inside it is empty.
          (should (file-exists-p file))
          (let ((store (ebp-sqlite-open file)))
            (unwind-protect
                (should-not (ebp-store-known-p store partition event-id))
              (ebp-store-close store))))
      (delete-directory directory t))))

(ert-deftest ebp-test-edit-open-reconcile-seam ()
  "SPEC 19.3 / amendment #71: the :edit-open-function hook sees the seed
and the prior mirror text, after the mirror adopts the fresh session."
  (let* ((calls nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts")
                  :edit-open-function
                  (lambda (c doc eid seed prior)
                    ;; The mirror already carries the seed: a reconciling
                    ;; edit.apply from here sees the new session/seq.
                    (push (list doc eid seed prior
                                (ebp-client-editor-text c doc eid))
                          calls)))))
    (ebp-client--handle-edit-open
     client (list :document "doc:1" :editor_id "body"
                  :session (make-string 32 ?0) :seq 0
                  :text "fresh seed" :cursor 0))
    (should (equal (car calls)
                   '("doc:1" "body" "fresh seed" nil "fresh seed")))
    ;; Reconnect: a second open for the same identity exposes the prior text.
    (ebp-client--handle-edit-open
     client (list :document "doc:1" :editor_id "body"
                  :session (make-string 32 ?1) :seq 0
                  :text "reconnect seed" :cursor 0))
    (should (equal (car calls)
                   '("doc:1" "body" "reconnect seed" "fresh seed"
                     "reconnect seed")))))

(ert-deftest ebp-test-after-replay-settled ()
  "The :after-replay-function seam fires only in READY with the backlog
drained (remaining 0)."
  (let* ((fired nil)
         (client (ebp-client-create
                  :receipt-file (make-temp-file "ebp-test-receipts")
                  :after-replay-function
                  (lambda (_c summary) (push summary fired)))))
    ;; Not ready: never fires.
    (setf (ebp-client-replay-summary client) '(:remaining 0))
    (ebp-client--replay-settled client)
    (should-not fired)
    ;; Ready with a backlog: not yet.
    (setf (ebp-client-state client) 'ready
          (ebp-client-replay-summary client) '(:remaining 2))
    (ebp-client--replay-settled client)
    (should-not fired)
    ;; Ready and drained: fires with the summary.
    (setf (ebp-client-replay-summary client) '(:remaining 0 :delivered 2))
    (ebp-client--replay-settled client)
    (should (equal fired '((:remaining 0 :delivered 2))))))

;;;; W10 — overload (SPEC 22.3, §24.6 item 14; docs/W10-overload-plan.md)

(ert-deftest ebp-test-sender-ceiling-refuses-and-recovers ()
  "SPEC 22.3 sender ceiling: hold at `ebp-overload-hold', sticky until
`ebp-overload-resume', refusal concluded locally/synchronously/once with
1401 and NOTHING on the wire, `queue.replay' exempt, decrement
exactly-once.  The library calls are stubbed so the ceiling logic is
what is under test; the loopback tests cover the live path."
  (let ((client (ebp-client-create :receipt-file (make-temp-file "ebp-ovl")))
        (sent '()) (refusals '()))
    ;; The ceiling sits after the SPEC 24.2 granted gate; grant the
    ;; capability so the ceiling, not the gate, is what refuses here.
    (setf (ebp-client-granted client) ["surfaces.dialog"])
    (cl-letf (((symbol-function 'jsonrpc-async-request)
               (cl-function
                (lambda (_conn method _params &key success-fn
                               &allow-other-keys)
                  (push (cons method success-fn) sent))))
              ((symbol-function 'jsonrpc--next-request-id) (lambda (_c) 41)))
      ;; Fill to the hold mark; every one goes to the library.
      (dotimes (_ ebp-overload-hold)
        (should (ebp-client--request client 'surface.update '(:x 1) #'ignore)))
      (should (= (ebp-client-outstanding client) ebp-overload-hold))
      (should (= (length sent) ebp-overload-hold))
      ;; The next is refused: nil id, synchronous 1401, wire untouched.
      (should-not (ebp-client--request
                   client 'dialog.show '(:y 2)
                   (lambda (r e) (push (cons r e) refusals))))
      (should (equal refusals
                     '((nil . (:code 1401
                               :message "Outstanding requests exhausted"
                               :data (:kind "overloaded")
                               :ebp-local t)))))
      (should (= (length sent) ebp-overload-hold))
      ;; Sticky: one answer arriving does not lift the hold ...
      (funcall (cdr (car sent)) '(:ok t))
      (should (= (ebp-client-outstanding client) (1- ebp-overload-hold)))
      (should-not (ebp-client--request client 'dialog.show '(:y 3)
                                       (lambda (r e)
                                         (push (cons r e) refusals))))
      (should (= (length refusals) 2))
      ;; ... but queue.replay is exempt even while held (§22.3's
      ;; single-flight clause: refusing it forges blocked_by).
      (should (ebp-client--request client 'queue.replay '(:z 1) #'ignore))
      (should (= (length sent) (1+ ebp-overload-hold)))
      ;; Exactly-once: a duplicate conclusion cannot double-decrement.
      (funcall (cdr (car sent)) '(:ok t))
      (funcall (cdr (car sent)) '(:ok t))
      (should (= (ebp-client-outstanding client) (1- ebp-overload-hold)))
      ;; Drain to the resume mark: the hold lifts and requests flow.
      (while (> (ebp-client-outstanding client) ebp-overload-resume)
        (funcall (cdr (pop sent)) '(:ok t)))
      (should (ebp-client--request client 'dialog.show '(:y 4) #'ignore))
      (should-not (ebp-client-outstanding-held client)))))

(ert-deftest ebp-test-sender-ceiling-rolls-back-a-signalling-send ()
  "A send that SIGNALS must not burn an outstanding slot.
No continuation is registered and no callback ever runs, so without the
rollback the claim is permanent and repeated failures walk the client to
`ebp-overload-hold' on requests that never reached the wire.  The signal
must still escape: `jetpacs-shell-push' and the sections/results skins
all catch it by design.  Found by the app-tier verdict pass (B12)
against the W10 ceiling."
  (let ((client (ebp-client-create :receipt-file (make-temp-file "ebp-ovl"))))
    (cl-letf (((symbol-function 'jsonrpc--next-request-id) (lambda (_c) 7))
              ((symbol-function 'jsonrpc-async-request)
               (lambda (&rest _) (error "unserializable param"))))
      (dotimes (_ 50)
        (should-error (ebp-client--request client 'surface.update
                                           '(:bad "\xff") #'ignore)))
      (should (= (ebp-client-outstanding client) 0))
      (should-not (ebp-client-outstanding-held client)))
    ;; And a healthy request afterwards still claims and releases normally.
    (let (fire)
      (cl-letf (((symbol-function 'jsonrpc--next-request-id) (lambda (_c) 7))
                ((symbol-function 'jsonrpc-async-request)
                 (cl-function (lambda (_c _m _p &key success-fn
                                          &allow-other-keys)
                                (setq fire success-fn)))))
        (ebp-client--request client 'surface.update '(:ok t) #'ignore)
        (should (= (ebp-client-outstanding client) 1))
        (funcall fire '(:status "applied"))
        (should (= (ebp-client-outstanding client) 0))))))

(ert-deftest ebp-test-sender-ceiling-close-fails-locally ()
  "SPEC 22.3: on close, outstanding requests fail LOCALLY — jsonrpc's
sentinel errors every continuation, our callbacks conclude, the counter
returns to zero.  Live loopback; the companion swallows surface.update."
  (let ((concluded '()))
    (ebp-test--with-companion
        (server client
                (let ((kat (ebp-test--kat-script)))
                  (lambda (msg send)
                    ;; Handshake conforms; surface.update never answers.
                    (unless (equal (alist-get 'method msg) "surface.update")
                      (funcall kat msg send)))))
      (should (ebp-test--wait
               (lambda () (eq (ebp-client-state client) 'ready))))
      (dotimes (i 3)
        (ebp-client--request client 'surface.update (list :n i)
                             (lambda (_r e) (push e concluded))))
      (should (= (ebp-client-outstanding client) 3))
      ;; Kill OUR transport; the sentinel must conclude all three.
      (delete-process (ebp-client-process client))
      (should (ebp-test--wait (lambda () (= (length concluded) 3))))
      (should (= (ebp-client-outstanding client) 0))
      (should (cl-every (lambda (e) (plist-get e :code)) concluded)))))

(ert-deftest ebp-test-inbound-flood-bounded-in-order ()
  "§24.6 item 14, intent class: a one-blob flood of `state.changed' is
dispatched completely, exactly once, in wire order — the parsed queue
drains faster than it grows, which IS the bounded behavior; and the
reader is running (unpaused) when the storm has passed."
  (let ((got '()))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :after-ready
                 (lambda (send)
                   ;; A 400-notification burst; the loopback socket
                   ;; coalesces them into few large reads.
                   (dotimes (i 400)
                     (funcall send
                              (list :jsonrpc "2.0"
                                    :method "state.changed"
                                    :params (list :surface "app:main"
                                                  :revision_seen 1
                                                  :id "field"
                                                  :value i))))))
                :state-changed-function
                (lambda (_c _s _rev _id value) (push value got)))
      (should (ebp-test--wait (lambda () (= (length got) 400)) 15))
      (should (equal (nreverse got) (number-sequence 0 399)))
      (should-not (ebp-client-inbound-paused client))
      (should-not (ebp-client-overloaded client)))))

(ert-deftest ebp-test-inbound-pause-resume-and-in-send-guard ()
  "The backpressure lever against a REAL connection: high-water pauses
the reader (stop-process), the drain side resumes it at the low-water
mark, and the A8 §1.5 invariant holds — no pause is ever taken inside a
send, and any send resumes a paused reader first."
  (ebp-test--with-companion
      (server client (ebp-test--kat-script))
    (should (ebp-test--wait (lambda () (eq (ebp-client-state client) 'ready))))
    (let ((proc (ebp-client-process client)))
      ;; High-water with a synthetic backlog: the reader stops.
      (cl-letf (((symbol-function 'ebp-client--backlog)
                 (lambda (_c) ebp-overload-hold)))
        (ebp-client--inbound-check client))
      (should (ebp-client-inbound-paused client))
      (should (eq (process-status proc) 'stop))
      ;; Dispatch with the backlog still high: stays paused.
      (cl-letf (((symbol-function 'ebp-client--backlog)
                 (lambda (_c) (1+ ebp-overload-resume))))
        (ebp--with-dispatch client nil))
      (should (ebp-client-inbound-paused client))
      ;; Dispatch at the low-water mark: resumes.
      (cl-letf (((symbol-function 'ebp-client--backlog)
                 (lambda (_c) ebp-overload-resume)))
        (ebp--with-dispatch client nil))
      (should-not (ebp-client-inbound-paused client))
      (should (eq (process-status proc) 'open))
      ;; Inside a send, the pause is refused outright.
      (let ((ebp--in-send t))
        (cl-letf (((symbol-function 'ebp-client--backlog)
                   (lambda (_c) (* 2 ebp-overload-hold))))
          (ebp-client--inbound-check client)))
      (should-not (ebp-client-inbound-paused client))
      ;; A send through the connection resumes a paused reader FIRST.
      (setf (ebp-client-inbound-paused client) t)
      (stop-process proc)
      (ebp-client-notify client 'log.error '(:code 1400 :message "x"))
      (should-not (ebp-client-inbound-paused client))
      (should (eq (process-status proc) 'open)))))

(ert-deftest ebp-test-inbound-exhaustion-1401-then-close ()
  "SPEC 22.3 exhaustion: one `log.error' 1401 reaches the peer, the
connection closes, and the latch makes a second report impossible.
Driven twice — once via the backlog trigger, once via dispatch depth."
  ;; Backlog past EXHAUST (only reachable while sends kept pausing
  ;; forbidden): report + close.
  (ebp-test--with-companion
      (server client (ebp-test--kat-script))
    (should (ebp-test--wait (lambda () (eq (ebp-client-state client) 'ready))))
    (cl-letf (((symbol-function 'ebp-client--backlog)
               (lambda (_c) ebp-overload-exhaust)))
      (ebp-client--inbound-check client))
    (should (eq (ebp-client-state client) 'closed))
    (should (equal (car (ebp-client-close-reason client)) 'overloaded))
    (should (ebp-test--wait
             (lambda ()
               (cl-find-if
                (lambda (m) (and (equal (alist-get 'method m) "log.error")
                                 (eql (alist-get 'code (alist-get 'params m))
                                      1401)))
                (funcall (plist-get server :received))))))
    ;; The latch: a second trigger neither reports nor errors.
    (ebp-client--overload-close client 'again)
    (should (= 1 (cl-count-if
                  (lambda (m) (equal (alist-get 'method m) "log.error"))
                  (funcall (plist-get server :received))))))
  ;; Depth past the #124 bound at dispatch entry: same terminal shape.
  (ebp-test--with-companion
      (server client (ebp-test--kat-script))
    (should (ebp-test--wait (lambda () (eq (ebp-client-state client) 'ready))))
    (let ((ebp--dispatch-depth ebp-max-dispatch-depth))
      (should-error
       (ebp-client--notification-dispatcher client nil 'state.changed nil)))
    (should (eq (ebp-client-state client) 'closed))
    (should (equal (ebp-client-close-reason client)
                   '(overloaded dispatch-depth)))))

(ert-deftest ebp-test-ordered-stream-flood-in-order ()
  "§24.6 item 14, ordered class: a one-blob editor stream (open + 200
deltas) mirrors to exactly the in-order concatenation, with no resync —
no gap was ever observed, so none may be invented under load."
  (let ((final nil))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :after-ready
                 (lambda (send)
                   (funcall send '(:jsonrpc "2.0" :method "edit.open"
                                   :params (:document "doc:w10" :editor_id "e"
                                            :session "S" :seq 0 :text ""
                                            :cursor 0)))
                   (dotimes (i 200)
                     (funcall send
                              (list :jsonrpc "2.0" :method "edit.delta"
                                    :params
                                    (list :document "doc:w10" :editor_id "e"
                                          :session "S" :seq (1+ i)
                                          :start i :del 0
                                          :text (format "%c" (+ ?a (% i 26)))
                                          :len (1+ i))))))))
      (should (ebp-test--wait
               (lambda ()
                 (let ((text (ebp-client-editor-text client "doc:w10" "e")))
                   (and text (= (length text) 200) (setq final text))))
               15))
      (should (equal final
                     (apply #'concat
                            (cl-loop for i below 200
                                     collect (format "%c" (+ ?a (% i 26)))))))
      ;; No resync was provoked: the stream had no gap.
      (should-not (cl-find-if
                   (lambda (m) (equal (alist-get 'method m) "edit.resync"))
                   (funcall (plist-get server :received)))))))

(ert-deftest ebp-test-event-action-handler-event-retry ()
  "JA-2/B9: `ebp-client-event-retry' concludes the dispatch with a 1500
whose data.kind and advisory retry_after_s SURVIVE jsonrpc.el's
data-dropping reply path (the connection stash), commits no receipt (a
redelivered id runs the handler again), and forces the SPEC 15.3
queue.replay that unpauses the Companion's pump."
  (let ((runs 0))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :after-ready
                 (lambda (send)
                   (ebp-test--send-event send 500 (make-string 32 ?f))
                   (ebp-test--send-event send 501 (make-string 32 ?f))))
                :replay-retry-delay 0.15)
      (ebp-client-register-action
       client "demo.count"
       (lambda (c _p) (cl-incf runs) (ebp-client-event-retry c 1)))
      (should (ebp-test--wait
               (lambda () (ebp-test--response-for server 501))))
      (dolist (id '(500 501))
        (let* ((resp (ebp-test--response-for server id))
               (err (alist-get 'error resp)))
          (should err)
          (should (equal (alist-get 'code err) 1500))
          (should (equal (alist-get 'kind (alist-get 'data err))
                         "event-retry"))
          (should (equal (alist-get 'retry_after_s (alist-get 'data err)) 1))))
      ;; No receipt was committed: the SAME id ran the handler twice.
      (should (= runs 2))
      ;; The forced queue.replay followed (the barrier already sent one).
      (should (ebp-test--wait
               (lambda ()
                 (>= (cl-count-if
                      (lambda (m) (equal (alist-get 'method m)
                                         "queue.replay"))
                      (funcall (plist-get server :received)))
                     2))
               20)))))

(ert-deftest ebp-test-force-replay-retry-survives-a-drained-cycle ()
  "P1-1 regression: the retry slot means PENDING, not ever-scheduled.
Drive a full cycle to drain (remaining 0, so nothing reschedules), then
force again — a SECOND queue.replay must go out.  Against the pre-fix
code the fired timer stays in the slot forever, the guard reads it as
\"one is already coming\", and the Companion's pump — unpaused only by
queue.replay — stalls for the rest of the session."
  (let ((replays 0)
        (client (ebp-client-create
                 :receipt-file (make-temp-file "ebp-retry-receipts")
                 :replay-retry-delay 0.05)))
    (unwind-protect
        (cl-letf (((symbol-function 'ebp-client--request)
                   (lambda (_c method _p callback &optional _t)
                     (when (eq method 'queue.replay)
                       (cl-incf replays)
                       ;; A CLEAN summary: the cycle drains and the
                       ;; recursive schedule declines to re-arm.
                       (funcall callback '(:remaining 0 :delivered 1) nil))
                     7)))
          (setf (ebp-client-state client) 'ready)
          (ebp-client--force-replay-retry client 0.05)
          (should (timerp (ebp-client-replay-retry-timer client)))
          (let ((deadline (+ (float-time) 3)))
            (while (and (= replays 0) (< (float-time) deadline))
              (accept-process-output nil 0.02)))
          (should (= replays 1))
          ;; The cycle is over: nothing pending, nothing in flight.
          (should-not (ebp-client-replay-retry-timer client))
          (should-not (ebp-client-replay-in-flight client))
          ;; THE ASSERTION: a later 1500 still gets a replay behind it.
          (ebp-client--force-replay-retry client 0.05)
          (let ((deadline (+ (float-time) 3)))
            (while (and (= replays 1) (< (float-time) deadline))
              (accept-process-output nil 0.02)))
          (should (= replays 2)))
      (when-let* ((tm (ebp-client-replay-retry-timer client)))
        (cancel-timer tm))
      (ebp-client-close client 'test-done))))

(ert-deftest ebp-test-force-replay-retry-is-single-flight ()
  "The other half of the guard: while a replay is PENDING or IN FLIGHT,
a second 1500 must not stack a redundant one."
  (let ((replays 0) (held nil)
        (client (ebp-client-create
                 :receipt-file (make-temp-file "ebp-retry-receipts2")
                 :replay-retry-delay 0.05)))
    (unwind-protect
        (cl-letf (((symbol-function 'ebp-client--request)
                   (lambda (_c method _p callback &optional _t)
                     (when (eq method 'queue.replay)
                       (cl-incf replays)
                       (setq held callback))   ; never conclude: in flight
                     7)))
          (setf (ebp-client-state client) 'ready)
          (ebp-client--force-replay-retry client 0.05)
          ;; PENDING: a second force is a no-op.
          (ebp-client--force-replay-retry client 0.05)
          (let ((deadline (+ (float-time) 3)))
            (while (and (= replays 0) (< (float-time) deadline))
              (accept-process-output nil 0.02)))
          (should (= replays 1))
          (should (ebp-client-replay-in-flight client))
          ;; IN FLIGHT: still a no-op.
          (ebp-client--force-replay-retry client 0.05)
          (should-not (ebp-client-replay-retry-timer client))
          (should (= replays 1))
          ;; Concluding it releases the claim.
          (funcall held '(:remaining 0) nil)
          (should-not (ebp-client-replay-in-flight client)))
      (when-let* ((tm (ebp-client-replay-retry-timer client)))
        (cancel-timer tm))
      (ebp-client-close client 'test-done))))

;;;; SPEC 23.3 / 23.5 — rented-library sinks and decode interning
;;
;; SPEC 24.6 item 12 (proof and volatile state excluded from logs) and item 4
;; (unknown-request/notification handling) over the LIVE jsonrpc.el path.
;; Both defects were invisible to the offline reference decoder: they live in
;; the rented library, so only a real connection exercises them.

(ert-deftest ebp-test-jsonrpc-warn-redacts-frame-bodies ()
  "SPEC 23.3/24.6-12: an undecodable frame body never reaches a log sink.
emacs-30.1 jsonrpc.el:768 warns with the whole `buffer-string', so a
volatile password in a truncated frame lands in *Warnings* AND
*Messages* unless `ebp--jsonrpc-warn-redact' intercepts it."
  (let ((inhibit-message t))
    ;; Both sinks start clean so the assertion cannot pass on staleness.
    (when-let* ((w (get-buffer "*Warnings*"))) (kill-buffer w))
    (with-current-buffer (get-buffer-create "*Messages*")
      (let ((inhibit-read-only t)) (erase-buffer)))
    (ebp-test--with-companion
        (server client (ebp-test--kat-script))
      (should (ebp-test--wait
               (lambda () (eq (ebp-client-state client) 'ready))))
      ;; Drive the decode failure through the client's real filter — the
      ;; wrapper, and therefore the redaction, is installed on it.
      (let ((body (format "{\"jsonrpc\":\"2.0\",\"params\":{\"password\":\"%s\"}"
                          ebp-test--secret)))
        (funcall (process-filter (ebp-client-process client))
                 (ebp-client-process client)
                 (ebp-encode-frame body)))
      (let ((sinks (ebp-test--sink-text)))
        ;; The point of the test: the secret is absent from both sinks.
        (should-not (string-search ebp-test--secret sinks))
        ;; ...and absent because we redacted, not because nothing warned.
        (should (string-search "jsonrpc diagnostic redacted" sinks))))))

(ert-deftest ebp-test-jsonrpc-warn-redaction-is-scoped ()
  "The advice is inert outside our filter — other jsonrpc.el consumers
\(eglot) keep their diagnostics.  Guards against a global gag."
  (let ((inhibit-message t))
    (when-let* ((w (get-buffer "*Warnings*"))) (kill-buffer w))
    (let ((ebp--in-filter nil))
      (jsonrpc--warn "unrelated consumer message %s" "PASSTHROUGH-TOKEN"))
    (should (string-search "PASSTHROUGH-TOKEN" (ebp-test--sink-text)))))

(ert-deftest ebp-test-decode-does-not-grow-the-global-obarray ()
  "SPEC 23.5: peer-supplied member and method names must not grow a
process-global pool.  jsonrpc.el parses `:object-type' plist and
`intern's the method before dispatch (emacs-30.1 jsonrpc.el:305,320) —
the note's exact failure.  Measured at the 30.1 floor before the fix:
one frame of 400 invented names grew the obarray by 400 and they
survived GC."
  (let ((inhibit-message t))
    (ebp-test--with-companion
        (server client (ebp-test--kat-script))
      (should (ebp-test--wait
               (lambda () (eq (ebp-client-state client) 'ready))))
      (let* ((count-atoms (lambda ()
                            (let ((n 0)) (mapatoms (lambda (_) (setq n (1+ n)))) n)))
             (before (funcall count-atoms))
             (members (mapconcat
                       (lambda (i) (format "\"ebp-peer-invented-%d\":%d" i i))
                       (number-sequence 1 400) ","))
             (frame (ebp-encode-frame
                     (format "{\"jsonrpc\":\"2.0\",\"method\":\"ebp.peer.invented.method\",\"params\":{%s}}"
                             members))))
        (funcall (process-filter (ebp-client-process client))
                 (ebp-client-process client) frame)
        (garbage-collect)
        (let ((grew (- (funcall count-atoms) before)))
          ;; 400 invented members + 1 invented method name. The sentinel is
          ;; pre-interned, so the conforming growth is 0; allow a small
          ;; margin for unrelated symbols Emacs interns during the run.
          (should (< grew 50))
          ;; Prove the frame really was decoded — a test that grew nothing
          ;; because nothing was parsed would pass vacuously.
          (should (string-search "ebp-peer-invented-1"
                                 (format "%S" (ebp-decoder-feed
                                               (ebp-make-decoder) frame)))))))))

(ert-deftest ebp-test-unknown-method-still-dispatches-correctly ()
  "SPEC 24.6 item 4: the obarray substitution must not change behavior —
an unknown REQUEST still answers -32601 and an unknown NOTIFICATION is
still ignored, over the live path with the sentinel in place."
  (let ((inhibit-message t)
        (replies '()))
    (ebp-test--with-companion
        (server client
         (lambda (msg send)
           (funcall (ebp-test--kat-script) msg send)))
      (should (ebp-test--wait
               (lambda () (eq (ebp-client-state client) 'ready))))
      (let ((conn (ebp-client-connection client)))
        ;; An unknown REQUEST: the dispatcher must answer -32601, not
        ;; signal or hang, even though the method name was replaced.
        (should (eq :method-not-found
                    (condition-case err
                        (progn (ebp-client--request-dispatcher
                                client conn 'totally.unknown.method nil)
                               :no-error)
                      (jsonrpc-error
                       (if (eq (alist-get 'jsonrpc-error-code (cdr err))
                               -32601)
                           :method-not-found
                         :wrong-code)))))
        ;; An unknown NOTIFICATION is ignored: no signal, no reply. (It
        ;; returns `message's string, so assert the absence of a signal
        ;; rather than a nil value.)
        (should (eq :ignored
                    (condition-case nil
                        (progn (ebp-client--notification-dispatcher
                                client conn 'totally.unknown.notification nil)
                               :ignored)
                      (error :signalled))))
        (ignore replies)))))

;;;; Amendment #172 (R5): edit.candidate.doc against the RETAINED reply

(defun ebp-test--candidate-client (&optional fn)
  "A connectionless client mirroring \"doc:cd\"/\"body\" at seq 4.
FN, when given, is the client-wide completion function."
  (let ((client (apply #'ebp-client-create
                       :receipt-file (make-temp-file "ebp-test-receipts")
                       (when fn (list :edit-complete-function fn)))))
    (puthash (cons "doc:cd" "body")
             (list :session (make-string 32 ?a) :seq 4 :text "ab" :cursor 2)
             (ebp-client-editors client))
    client))

(defun ebp-test--candidate-doc (client seq index &optional session)
  "Drive `ebp-client--handle-candidate-doc' for the fixture editor."
  (ebp-client--handle-candidate-doc
   client (list :document "doc:cd" :editor_id "body"
                :session (or session (make-string 32 ?a))
                :seq seq :index index)))

(defun ebp-test--candidate-doc-code (client seq index &optional session)
  "The `jsonrpc-error' code the fixture request signals."
  (let ((err (should-error (ebp-test--candidate-doc client seq index session)
                           :type 'jsonrpc-error)))
    (alist-get 'jsonrpc-error-code (cdr err))))

(ert-deftest ebp-test-candidate-doc-comparand-is-the-retained-reply ()
  "Amendment #172: the comparand is the RETAINED `edit.complete' reply,
never the live mirror.  After a qualifying delta advances the mirror —
the #171-extension window the method exists for — the retained seq
answers and the LIVE seq is refused; a live-mirror comparand would
flip both.  The session half stands alone: a matching seq under a
different session is stale (after a resync, seq restarts at 0 and can
re-reach the retained value, so seq alone cannot carry the epoch)."
  (let* ((session (make-string 32 ?a))
         (client (ebp-test--candidate-client
                  (lambda (_doc _eid _text _cursor)
                    (setq ebp-edit-complete-doc-provider
                          (lambda (i) (format "doc-%d" i)))
                    (cons "a" (list (list :label "alpha")
                                    (list :label "beta")))))))
    (ebp-client--handle-edit-complete
     client (list :document "doc:cd" :editor_id "body"
                  :session session :seq 4 :cursor 2))
    (ebp-client--handle-edit-delta
     client (list :document "doc:cd" :editor_id "body" :session session
                  :seq 5 :start 2 :del 0 :text "c" :len 3))
    (should (equal (ebp-test--candidate-doc client 4 0) '(:doc "doc-0")))
    (should (equal (ebp-test--candidate-doc-code client 5 0) 1201))
    (should (equal (ebp-test--candidate-doc-code
                    client 4 0 (make-string 32 ?b))
                   1201))))

(ert-deftest ebp-test-candidate-doc-minted-on-every-arm-and-superseded ()
  "The cell is minted on EVERY answer including the no-fn empty arm
\(count 0, provider nil — any index is out of range, a bare 1201
distinct from stale), and the next answer for the same key supersedes
it in place."
  (let* ((client (ebp-test--candidate-client))
         (params (list :document "doc:cd" :editor_id "body"
                       :session (make-string 32 ?a) :seq 4 :cursor 2)))
    ;; No fn at all: the empty arm still mints.  The cell is asserted
    ;; DIRECTLY (R5 review): through the wire alone, a missing cell and
    ;; a count-0 cell both answer 1201, so the mint pin needs the hash.
    (ebp-client--handle-edit-complete client params)
    (let ((cell (gethash (cons "doc:cd" "body")
                         (ebp-client-candidate-replies client))))
      (should cell)
      (should (equal (plist-get cell :count) 0))
      (should-not (plist-get cell :provider)))
    (should (equal (ebp-test--candidate-doc-code client 4 0) 1201))
    ;; An override supersedes the retained cell at the same seq.
    (puthash "doc:cd"
             (lambda (_doc _eid _text _cursor)
               (setq ebp-edit-complete-doc-provider
                     (lambda (i) (format "over-%d" i)))
               (cons "o" (list (list :label "one"))))
             (ebp-client-edit-complete-overrides client))
    (ebp-client--handle-edit-complete client params)
    (should (equal (ebp-test--candidate-doc client 4 0) '(:doc "over-0")))))

(ert-deftest ebp-test-candidate-doc-out-of-order-supersession ()
  "R5 review F9: retention is gated on the answer still being CURRENT.
A nested `edit.complete' dispatched under a blocking harvest answers
FIRST (at seq N+1); the outer, older answer (at seq N) returning
afterwards must NOT overwrite the newer cell — otherwise the
Companion's displayed offer points at a reply Emacs no longer retains
and every doc request 1201s in exactly the slow-LSP-plus-typing
window."
  (let* ((session (make-string 32 ?a))
         (outer-ran nil)
         client)
    (setq client
          (ebp-test--candidate-client
           (lambda (_doc _eid _text _cursor)
             (if outer-ran
                 (progn
                   (setq ebp-edit-complete-doc-provider
                         (lambda (i) (format "inner-%d" i)))
                   (cons "i" (list (list :label "inner"))))
               (setq outer-ran t)
               ;; What the process filter does under a blocking wait:
               ;; a delta advances the mirror, a nested edit.complete
               ;; answers at the new seq.
               (ebp-client--handle-edit-delta
                client (list :document "doc:cd" :editor_id "body"
                             :session session :seq 5 :start 2 :del 0
                             :text "c" :len 3))
               (ebp-client--handle-edit-complete
                client (list :document "doc:cd" :editor_id "body"
                             :session session :seq 5 :cursor 3))
               (setq ebp-edit-complete-doc-provider
                     (lambda (i) (format "outer-%d" i)))
               (cons "o" (list (list :label "outer-a")
                               (list :label "outer-b")))))))
    (let ((outer-reply (ebp-client--handle-edit-complete
                        client (list :document "doc:cd" :editor_id "body"
                                     :session session :seq 4 :cursor 2))))
      ;; F9's second half: only RETENTION is skipped — the outer reply
      ;; still goes out, well-formed.
      (should (equal (plist-get outer-reply :prefix) "o"))
      (should (= (length (plist-get outer-reply :candidates)) 2)))
    (should (equal (ebp-test--candidate-doc client 5 0) '(:doc "inner-0")))
    (should (equal (ebp-test--candidate-doc-code client 4 0) 1201))))

(ert-deftest ebp-test-candidate-doc-float-seeded-mirror-still-answers ()
  "R5 review: a peer may carry seq as an integral float (JSON does not
distinguish), seeding the mirror with 4.0.  The retained cell stores
the NORMALIZED integer, so a doc request at integer 4 — or 4.0 —
answers; an un-normalized cell would `eql'-refuse every fetch for a
perfectly current reply."
  (let ((client (ebp-client-create
                 :receipt-file (make-temp-file "ebp-test-receipts")
                 :edit-complete-function
                 (lambda (_doc _eid _text _cursor)
                   (setq ebp-edit-complete-doc-provider
                         (lambda (i) (format "f-%d" i)))
                   (cons "p" (list (list :label "one"))))))
        (session (make-string 32 ?f)))
    (ebp-client--handle-edit-open
     client (list :document "doc:cd" :editor_id "body"
                  :session session :seq 4.0 :text "ab" :cursor 2))
    (ebp-client--handle-edit-complete
     client (list :document "doc:cd" :editor_id "body"
                  :session session :seq 4.0 :cursor 2))
    (should (equal (ebp-test--candidate-doc client 4 0 session)
                   '(:doc "f-0")))
    (should (equal (ebp-test--candidate-doc client 4.0 0 session)
                   '(:doc "f-0")))))

(ert-deftest ebp-test-candidate-doc-index-arms ()
  "Index -1 and count are 1201; count-1 answers.  The integral-float
twin: 1.0 and 4.0 are the integers they equal (`integralLongOrNull'
reads by VALUE on the Kotlin side, and a plain `integerp' here would
diverge on the same frame); 5.5 and a string seq are one -32602 arm —
never a `wrong-type-argument' escaping as -32603."
  (let ((client (ebp-test--candidate-client
                 (lambda (_doc _eid _text _cursor)
                   (setq ebp-edit-complete-doc-provider
                         (lambda (i) (format "d-%d" i)))
                   (cons "p" (list (list :label "one")
                                   (list :label "two")))))))
    (ebp-client--handle-edit-complete
     client (list :document "doc:cd" :editor_id "body"
                  :session (make-string 32 ?a) :seq 4 :cursor 2))
    (should (equal (ebp-test--candidate-doc-code client 4 -1) 1201))
    (should (equal (ebp-test--candidate-doc-code client 4 2) 1201))
    (should (equal (ebp-test--candidate-doc client 4 1.0) '(:doc "d-1")))
    (should (equal (ebp-test--candidate-doc client 4.0 0) '(:doc "d-0")))
    (should (equal (ebp-test--candidate-doc-code client 4 5.5) -32602))
    (should (equal (ebp-test--candidate-doc-code client "4" 0) -32602))
    (let ((err (should-error
                (ebp-client--handle-candidate-doc
                 client '(:document "doc:cd" :editor_id "body"
                          :session "x" :seq 4))
                :type 'jsonrpc-error)))
      (should (equal (alist-get 'jsonrpc-error-code (cdr err)) -32602)))))

(ert-deftest ebp-test-candidate-doc-outlives-the-accept ()
  "The applied goldens' lifetime pin (frames.golden 46-48): the accept
delta at seq 5 claims the completion OFFER, not the retained cell — a
doc request at the retained seq 4 still answers afterwards.  Clearing
is the #151 memory bound at session events, not an accept side
effect."
  (let* ((session (make-string 32 ?a))
         (client (ebp-test--candidate-client
                  (lambda (_doc _eid _text _cursor)
                    (setq ebp-edit-complete-doc-provider
                          (lambda (i) (format "d-%d" i)))
                    (cons "p" (list (list :label "print")))))))
    (ebp-client--handle-edit-complete
     client (list :document "doc:cd" :editor_id "body"
                  :session session :seq 4 :cursor 2))
    (ebp-client--handle-edit-delta
     client (list :document "doc:cd" :editor_id "body" :session session
                  :seq 5 :start 0 :del 2 :text "print()" :len 7
                  :accept t))
    (should (equal (ebp-test--candidate-doc client 4 0) '(:doc "d-0")))))

(ert-deftest ebp-test-candidate-doc-session-event-clears ()
  "The four ebp.el session events reclaim the cell: edit.close,
edit.open's reseed, the edit.resync callback's replace, and
forget-pairing's clrhash."
  (let* ((session (make-string 32 ?a))
         (fn (lambda (_doc _eid _text _cursor)
               (setq ebp-edit-complete-doc-provider (lambda (_i) "d"))
               (cons "p" (list (list :label "one")))))
         (client (ebp-test--candidate-client fn))
         (arm (lambda (seq)
                (ebp-client--handle-edit-complete
                 client (list :document "doc:cd" :editor_id "body"
                              :session session :seq seq :cursor 2)))))
    ;; close
    (funcall arm 4)
    (ebp-client--handle-edit-close
     client '(:document "doc:cd" :editor_id "body"))
    (should (equal (ebp-test--candidate-doc-code client 4 0) 1201))
    ;; reseed (edit.open over a live cell)
    (ebp-client--handle-edit-open
     client (list :document "doc:cd" :editor_id "body"
                  :session session :seq 4 :text "ab" :cursor 2))
    (funcall arm 4)
    (ebp-client--handle-edit-open
     client (list :document "doc:cd" :editor_id "body"
                  :session (make-string 32 ?b) :seq 0 :text "ab" :cursor 2))
    (should (equal (ebp-test--candidate-doc-code client 4 0) 1201))
    ;; resync: the callback replacing the mirror drops the cell — the
    ;; fresh session restarts seq at 0, which can re-reach a retained
    ;; value, so the cell must not survive on the seq comparand alone.
    (let (captured)
      (cl-letf (((symbol-function 'ebp-client--request)
                 (lambda (_c _method _params cb &optional _t)
                   (setq captured cb))))
        (puthash (cons "doc:cd" "body")
                 (list :session session :seq 4 :text "ab" :cursor 2)
                 (ebp-client-editors client))
        (funcall arm 4)
        (ebp-client-edit-resync client "doc:cd" "body")
        (funcall captured
                 (list :session (make-string 32 ?c) :seq 0
                       :text "ab" :cursor 2)
                 nil))
      (should (equal (ebp-test--candidate-doc-code client 4 0) 1201)))
    ;; forget-pairing
    (puthash (cons "doc:cd" "body")
             (list :session session :seq 4 :text "ab" :cursor 2)
             (ebp-client-editors client))
    (funcall arm 4)
    (should (= (hash-table-count (ebp-client-candidate-replies client)) 1))
    (ebp-client-forget-pairing client)
    (should (= (hash-table-count (ebp-client-candidate-replies client)) 0))))

(ert-deftest ebp-test-candidate-doc-cap-boundaries ()
  "The SHOULD-cap truncates at a Unicode-scalar boundary at or below
16384 UTF-8 octets.  Three pins the single \"<= 16384\" assertion
cannot give (R5 review F20): a doc of exactly the cap ships
UNTRUNCATED; a 2-byte-char doc lands EXACTLY on the cap; a 3-byte-char
doc lands one octet BELOW it (16383), because the scalar boundary sits
there — a converge-one-short binary search fails the second, an
off-by-one the first or third."
  (let* ((exact (make-string 16384 ?x))
         (two-byte (make-string 9000 ?é))
         (three-byte (make-string 6000 ?€))
         (client (ebp-test--candidate-client
                  (lambda (_doc _eid _text _cursor)
                    (setq ebp-edit-complete-doc-provider
                          (lambda (i)
                            (nth i (list exact two-byte three-byte))))
                    (cons "p" (list (list :label "a") (list :label "b")
                                    (list :label "c")))))))
    (ebp-client--handle-edit-complete
     client (list :document "doc:cd" :editor_id "body"
                  :session (make-string 32 ?a) :seq 4 :cursor 2))
    (should (equal (plist-get (ebp-test--candidate-doc client 4 0) :doc)
                   exact))
    (let ((d (plist-get (ebp-test--candidate-doc client 4 1) :doc)))
      (should (= (string-bytes d) 16384))
      (should (equal d (substring two-byte 0 8192))))
    (let ((d (plist-get (ebp-test--candidate-doc client 4 2) :doc)))
      (should (= (string-bytes d) 16383))
      (should (equal d (substring three-byte 0 5461))))))

(ert-deftest ebp-test-candidate-doc-degrades-to-empty ()
  "Every provider failure is \"\" on the wire, never -32603: a
provider that signals, answers a non-string, answers a raw-byte string
or a lone surrogate (both refused by json.c AFTER a handler returns —
the pre-flight serialize gate is the last link), and a reply whose fn
set no provider at all."
  (let ((client (ebp-test--candidate-client
                 (lambda (_doc _eid _text _cursor)
                   (setq ebp-edit-complete-doc-provider
                         (lambda (i)
                           (pcase i
                             (0 (error "boom"))
                             (1 42)
                             (2 (concat "x" (string 4194176)))
                             (3 (string #xD800))
                             ;; The R5 review's order pin: garbage PAST
                             ;; the cap.  Gate-after-truncate would ship
                             ;; the innocent-looking 16384-octet prefix.
                             (4 (concat (make-string 17000 ?x)
                                        (string 4194176)))
                             (5 "fine"))))
                   (cons "p" (list (list :label "a") (list :label "b")
                                   (list :label "c") (list :label "d")
                                   (list :label "e") (list :label "f")))))))
    (ebp-client--handle-edit-complete
     client (list :document "doc:cd" :editor_id "body"
                  :session (make-string 32 ?a) :seq 4 :cursor 2))
    (dotimes (i 5)
      (should (equal (ebp-test--candidate-doc client 4 i) '(:doc ""))))
    (should (equal (ebp-test--candidate-doc client 4 5) '(:doc "fine"))))
  ;; A fn that returns candidates but arms nothing: the MAY-be-empty arm.
  (let ((client (ebp-test--candidate-client
                 (lambda (_doc _eid _text _cursor)
                   (cons "p" (list (list :label "a")))))))
    (ebp-client--handle-edit-complete
     client (list :document "doc:cd" :editor_id "body"
                  :session (make-string 32 ?a) :seq 4 :cursor 2))
    (should (equal (ebp-test--candidate-doc client 4 0) '(:doc "")))))

(ert-deftest ebp-test-candidate-doc-error-extras-on-the-wire ()
  "R5 review F17: `ebp-client--error' stashes data extras on the
CONNECTION, so only a real round trip can pin them — the connectionless
fixtures above see bare 1201s on both arms.  The stale arm carries
data.reason \"editor-stale\"; the range arm carries data.kind with NO
reason member (the ratified text names a reason for the stale arm
only)."
  (let ((session (make-string 32 ?e)))
    (ebp-test--with-companion
        (server client
                (ebp-test--kat-script
                 :after-ready
                 (lambda (send)
                   (funcall send
                            `(:jsonrpc "2.0" :method "edit.open"
                              :params (:document "doc:cd" :editor_id "body"
                                       :session ,session :seq 0
                                       :text "ab" :cursor 2)))
                   (funcall send
                            `(:jsonrpc "2.0" :id "cpk" :method "edit.complete"
                              :params (:document "doc:cd" :editor_id "body"
                                       :session ,session :seq 0 :cursor 2)))
                   (funcall send
                            `(:jsonrpc "2.0" :id "cd-stale"
                              :method "edit.candidate.doc"
                              :params (:document "doc:cd" :editor_id "body"
                                       :session ,session :seq 7 :index 0)))
                   (funcall send
                            `(:jsonrpc "2.0" :id "cd-range"
                              :method "edit.candidate.doc"
                              :params (:document "doc:cd" :editor_id "body"
                                       :session ,session :seq 0
                                       :index 0))))))
      (ignore client)
      (should (ebp-test--wait
               (lambda ()
                 (cl-find-if (lambda (m) (equal (alist-get 'id m) "cd-range"))
                             (funcall (plist-get server :received))))))
      (let* ((msgs (funcall (plist-get server :received)))
             (stale (cl-find-if (lambda (m)
                                  (equal (alist-get 'id m) "cd-stale"))
                                msgs))
             (range (cl-find-if (lambda (m)
                                  (equal (alist-get 'id m) "cd-range"))
                                msgs))
             (stale-err (alist-get 'error stale))
             (range-err (alist-get 'error range)))
        (should (equal (alist-get 'code stale-err) 1201))
        (should (equal (alist-get 'kind (alist-get 'data stale-err))
                       "content-invalid"))
        (should (equal (alist-get 'reason (alist-get 'data stale-err))
                       "editor-stale"))
        (should (equal (alist-get 'code range-err) 1201))
        (should (equal (alist-get 'kind (alist-get 'data range-err))
                       "content-invalid"))
        (should-not (assq 'reason (alist-get 'data range-err)))))))

(ert-deftest ebp-client-store-open-creates-missing-directory ()
  "`ebp-receipt-file' defaults into an `ebp' subdirectory that need not
exist yet; the client creates it so the first session has a store."
  (skip-unless (and (fboundp 'sqlite-available-p) (sqlite-available-p)))
  (let* ((root (make-temp-file "ebp-store-dir" t))
         (file (expand-file-name "nested/deeper/ebp-receipts" root))
         (client nil))
    (unwind-protect
        (progn
          (should-not (file-exists-p (file-name-directory file)))
          (setq client (ebp-client-create :receipt-file file))
          (should (file-directory-p (file-name-directory file)))
          (should (ebp-client-store client)))
      (when client (ebp-client-close client 'test))
      (delete-directory root t))))

(ert-deftest ebp-client-receipt-file-resolves-under-ebp-directory ()
  "`ebp-receipt-file' is a name under `ebp-directory', resolved at
client creation: relocating the directory moves the default store, a
relative :receipt-file lands there too, and an absolute one wins."
  (let* ((root (make-temp-file "ebp-dir" t))
         (ebp-directory (expand-file-name "data/" root))
         (ebp-receipt-file "ebp-receipts")
         (absolute (expand-file-name "elsewhere/receipts" root))
         (defaulted (ebp-client-create))
         (relative (ebp-client-create :receipt-file "other"))
         (explicit (ebp-client-create :receipt-file absolute))
         (none (ebp-client-create :receipt-file nil)))
    (unwind-protect
        (cl-flet ((configured (client)
                    (plist-get (ebp-client-config client) :receipt-file)))
          (should (equal (configured defaulted)
                         (expand-file-name "data/ebp-receipts" root)))
          (should (equal (configured relative)
                         (expand-file-name "data/other" root)))
          (should (equal (configured explicit) absolute))
          (should-not (configured none))
          (should-not (ebp-client-store none))
          (when (and (fboundp 'sqlite-available-p) (sqlite-available-p))
            (should (file-exists-p (configured defaulted)))
            (should (file-exists-p (configured relative)))
            (should (file-exists-p absolute))))
      (dolist (client (list defaulted relative explicit none))
        (ebp-client-close client 'test))
      (delete-directory root t))))

(ert-deftest ebp-client-store-open-survives-uncreatable-directory ()
  "A directory that cannot be created is one more unavailable store:
no signal, a nil slot, and 1500 event-retry downstream."
  (let* ((blocker (make-temp-file "ebp-store-blocker"))
         (file (expand-file-name "sub/ebp-receipts" blocker))
         (client nil))
    (unwind-protect
        (progn
          (setq client (ebp-client-create :receipt-file file))
          (should-not (ebp-client-store client)))
      (when client (ebp-client-close client 'test))
      (delete-file blocker))))

;;;; SPEC 5.2-5.4: transport profiles (amendment #190)

(ert-deftest ebp-test-connect-rejects-misconfigured-transport ()
  "A bad transport configuration is a caller error raised before any
client, store, or socket exists — never a client left redialing."
  (should-error (ebp-connect "127.0.0.1" 1 :transport 'carrier-pigeon)
                :type 'error)
  (should-error (ebp-connect "/tmp/x.sock" 8765 :transport 'loopback-unix)
                :type 'error)
  (should-error (ebp-connect nil nil :transport 'loopback-unix)
                :type 'error)
  ;; A profile a sibling module provides is named with the feature to load.
  (unless (featurep 'ebp-tls)
    (let ((err (should-error (ebp-connect "127.0.0.1" 8766 :transport 'network-tls)
                             :type 'error)))
      (should (string-search "(require 'ebp-tls)" (error-message-string err))))))

(ert-deftest ebp-test-core-does-not-load-binder-machinery ()
  "The SPEC 5.7 pool and strict receiver are `ebp-binder', loaded by the
binder profile modules; a dialing Emacs — this suite loads only the core,
the wire layer, and the store — never carries them."
  (should-not (featurep 'ebp-binder))
  (should-not (fboundp 'ebp--make-binder))
  (should-not (fboundp 'ebp--receive-strict)))

(ert-deftest ebp-test-mandatory-dialers-are-registry-entries ()
  "SPEC 5.2/5.3: the two mandatory dialers plug into the same registry a
module-provided profile does — a `:open' that returns the socket — so the
core opens every dialer through one seam and names no profile itself."
  (dolist (profile '(loopback-tcp loopback-unix))
    (let ((entry (ebp--transport profile)))
      (should (eq (plist-get entry :role) 'dialer))
      (should (functionp (plist-get entry :open)))))
  (should (functionp (plist-get (ebp--transport 'loopback-unix) :check))))

(ert-deftest ebp-test-transport-loopback-unix-handshakes-to-ready ()
  "SPEC 5.3: the identical handshake over a Unix-domain socket, HOST = path."
  (let* ((dir (make-temp-file "ebp-unix" t))
         (path (expand-file-name "companion.sock" dir))
         (server (ebp-test--start-companion (ebp-test--kat-script) path 'local))
         (ready nil)
         (client (apply #'ebp-connect path nil
                        (ebp-test--kat-config
                         :transport 'loopback-unix
                         :ready-function (lambda (_c) (setq ready t))))))
    (unwind-protect
        (progn
          (should (ebp-test--wait (lambda () ready)))
          (should (eq (ebp-client-state client) 'ready))
          (should (equal (mapcar (lambda (m) (alist-get 'method m))
                                 (funcall (plist-get server :received)))
                         '("session.hello" "auth.response"
                           "queue.replay" "session.ready"))))
      (ignore-errors (ebp-client-close client 'test-done))
      (funcall (plist-get server :stop))
      (delete-directory dir t))))

(ert-deftest ebp-test-transport-loopback-unix-refuses-foreign-owner ()
  "SPEC 5.3: a socket file owned by another user is a squatter, not the
Companion — refused before any byte is written, and terminal for redial."
  (let* ((dir (make-temp-file "ebp-unix-owner" t))
         (path (expand-file-name "companion.sock" dir))
         (server (ebp-test--start-companion (ebp-test--kat-script) path 'local)))
    (unwind-protect
        (let ((err (cl-letf (((symbol-function 'user-uid) (lambda () -1)))
                     (should-error
                      (apply #'ebp-connect path nil
                             (ebp-test--kat-config
                              :transport 'loopback-unix
                              :reconnect-initial-delay 0.05
                              :reconnect-max-delay 0.1))
                      :type 'ebp-transport-refused))))
          (should (eq (cadr err) 'socket-owner-mismatch))
          (should (equal (nth 2 err) path))
          ;; Terminal: nothing ever reaches the listener, not even after
          ;; the redial backoff would have fired.
          (dotimes (_ 10) (accept-process-output nil 0.05))
          (should (null (funcall (plist-get server :received)))))
      (funcall (plist-get server :stop))
      (delete-directory dir t))))

;;;; The store seam: the core names no backend

(cl-defstruct ebp-test-fake-store
  "A SPEC 14.4 store that implements only the `ebp-store' contract."
  file partition (known nil) (closed nil))

(cl-defmethod ebp-store-known-p ((store ebp-test-fake-store) pairing-id event-id)
  (and (member (cons pairing-id event-id) (ebp-test-fake-store-known store)) t))

(cl-defmethod ebp-store-admit-completed
  ((store ebp-test-fake-store) pairing-id event-id _now-ms)
  (if (ebp-store-known-p store pairing-id event-id)
      'duplicate
    (push (cons pairing-id event-id) (ebp-test-fake-store-known store))
    'admitted))

(cl-defmethod ebp-store-surface-floors ((_store ebp-test-fake-store) _pairing-id)
  nil)

(cl-defmethod ebp-store-prune ((_store ebp-test-fake-store) _now-ms _retention-ms)
  0)

(cl-defmethod ebp-store-close ((store ebp-test-fake-store))
  (setf (ebp-test-fake-store-closed store) t))

(ert-deftest ebp-test-store-is-reached-only-through-the-contract ()
  "`ebp-store-open-function' is the one seam between the core and a backend.
A store object that implements nothing but the `ebp-store' generics is
opened with the resolved path and the partition, carries a full
`event.action' round trip including the SPEC 14.4 duplicate answer, and
is closed with the client — so `ebp.el' never needs `ebp-sqlite'."
  (let* ((dir (make-temp-file "ebp-fake-store" t))
         (file (expand-file-name "receipts" dir))
         (opened nil)
         (ebp-store-open-function
          (lambda (path partition)
            (setq opened (list path partition))
            (make-ebp-test-fake-store :file path :partition partition)))
         (runs 0)
         (client (ebp-test--store-client :receipt-file file
                                         :pairing-id ebp-test--kat-pid))
         (store (ebp-client-store client)))
    (unwind-protect
        (progn
          (should (ebp-test-fake-store-p store))
          (should (equal opened (list file (ebp-client--partition client))))
          (ebp-client-register-action
           client "demo.count" (lambda (_c _p) (cl-incf runs) 'accepted))
          (let ((params (ebp-test--event-params (make-string 32 ?a))))
            (should (equal "accepted"
                           (plist-get (ebp-client--handle-event-action client params)
                                      :status)))
            (should (equal "duplicate"
                           (plist-get (ebp-client--handle-event-action client params)
                                      :status)))
            (should (= runs 1)))
          (ebp-client-close client 'test-done)
          (should (ebp-test-fake-store-closed store)))
      (ignore-errors (ebp-client-close client 'test-done))
      (delete-directory dir t))))

(provide 'ebp-wire-test)
;;; ebp-wire-test.el ends here

(ert-deftest ebp-test-client-section-patch-negotiates-before-reserving ()
  "Section patches use normal revision requests only on advertised app targets."
  (let ((client (ebp-client-create)) sent)
    (cl-letf (((symbol-function 'ebp-client--surface-request)
               (lambda (_client method surface params callback &rest _)
                 (setq sent (list method surface params callback)) 42)))
      (should-error (ebp-client-surface-patch client "app:test" 1 nil)
                    :type 'ebp-ungranted)
      (should-not sent)
      (setf (ebp-client-profiles client) '(:app (:features ["surface.patch"])))
      (should (= 42 (ebp-client-surface-patch
                     client "app:test" 1
                     '((:id "body" :node (:t "text" :id "body" :text "hello"))))))
      (should (eq (car sent) 'surface.patch))
      (should (= (plist-get (nth 2 sent) :base_revision) 1))
      (should (vectorp (plist-get (nth 2 sent) :replacements)))
      (should-error (ebp-client-surface-patch client "widget:test" 1 nil)
                    :type 'ebp-ungranted))))
