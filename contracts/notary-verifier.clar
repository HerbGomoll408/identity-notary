;; title: notary-verifier
;; version: 1.0.0
;; summary: Verifies claims and signatures related to notary operations
;; description: Manages notarization, claim verification, and signature authentication

;; constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-invalid-signature (err u103))
(define-constant err-expired (err u104))
(define-constant err-already-notarized (err u105))
(define-constant err-revoked (err u106))
(define-constant err-invalid-timestamp (err u107))
(define-constant err-not-verified (err u108))

;; Notarization status
(define-constant status-pending u0)
(define-constant status-verified u1)
(define-constant status-rejected u2)
(define-constant status-revoked u3)

;; data vars
(define-data-var notarization-nonce uint u0)
(define-data-var claim-nonce uint u0)
(define-data-var total-notarizations uint u0)
(define-data-var total-verified uint u0)

;; data maps
(define-map notarizations
  { notarization-id: uint }
  {
    requester: principal,
    document-hash: (buff 32),
    status: uint,
    notary: principal,
    timestamp: uint,
    expiry: uint,
    signature: (buff 65),
    metadata: (string-ascii 256)
  }
)

(define-map claims
  { claim-id: uint }
  {
    claimant: principal,
    claim-type: (string-ascii 32),
    claim-data: (buff 32),
    verified: bool,
    verifier: principal,
    created-at: uint,
    expiry: uint
  }
)

(define-map authorized-notaries
  { notary: principal }
  {
    active: bool,
    reputation: uint,
    total-notarizations: uint,
    registered-at: uint
  }
)

(define-map signature-verifications
  { signature-hash: (buff 32) }
  {
    signer: principal,
    verified: bool,
    verified-by: principal,
    verified-at: uint
  }
)

(define-map document-owners
  { document-hash: (buff 32) }
  { owner: principal, notarization-id: uint }
)

(define-map revocation-records
  { notarization-id: uint }
  { revoked-by: principal, revoked-at: uint, reason: (string-ascii 128) }
)

;; private functions
(define-private (is-contract-owner)
  (is-eq tx-sender contract-owner)
)

(define-private (is-authorized-notary (notary principal))
  (match (map-get? authorized-notaries { notary: notary })
    notary-data (get active notary-data)
    false
  )
)

(define-private (is-expired (expiry uint))
  (> stacks-block-height expiry)
)

(define-private (hash-signature (sig (buff 65)))
  (sha256 sig)
)

;; public functions
(define-public (register-notary)
  (begin
    (asserts! (is-none (map-get? authorized-notaries { notary: tx-sender })) err-already-notarized)
    (map-set authorized-notaries
      { notary: tx-sender }
      {
        active: true,
        reputation: u100,
        total-notarizations: u0,
        registered-at: stacks-block-height
      }
    )
    (ok true)
  )
)

(define-public (request-notarization (document-hash (buff 32)) (expiry uint) (metadata (string-ascii 256)))
  (let
    (
      (notarization-id (var-get notarization-nonce))
    )
    (asserts! (is-none (map-get? document-owners { document-hash: document-hash })) err-already-notarized)
    (asserts! (> expiry stacks-block-height) err-invalid-timestamp)
    (map-set notarizations
      { notarization-id: notarization-id }
      {
        requester: tx-sender,
        document-hash: document-hash,
        status: status-pending,
        notary: tx-sender,
        timestamp: stacks-block-height,
        expiry: expiry,
        signature: 0x0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000,
        metadata: metadata
      }
    )
    (map-set document-owners
      { document-hash: document-hash }
      { owner: tx-sender, notarization-id: notarization-id }
    )
    (var-set notarization-nonce (+ notarization-id u1))
    (var-set total-notarizations (+ (var-get total-notarizations) u1))
    (ok notarization-id)
  )
)

(define-public (verify-notarization (notarization-id uint) (signature (buff 65)))
  (let
    (
      (notarization (unwrap! (map-get? notarizations { notarization-id: notarization-id }) err-not-found))
      (notary-data (unwrap! (map-get? authorized-notaries { notary: tx-sender }) err-unauthorized))
    )
    (asserts! (get active notary-data) err-unauthorized)
    (asserts! (is-eq (get status notarization) status-pending) err-not-verified)
    (asserts! (not (is-expired (get expiry notarization))) err-expired)
    (map-set notarizations
      { notarization-id: notarization-id }
      (merge notarization {
        status: status-verified,
        notary: tx-sender,
        signature: signature
      })
    )
    (map-set signature-verifications
      { signature-hash: (hash-signature signature) }
      {
        signer: tx-sender,
        verified: true,
        verified-by: tx-sender,
        verified-at: stacks-block-height
      }
    )
    (map-set authorized-notaries
      { notary: tx-sender }
      (merge notary-data { total-notarizations: (+ (get total-notarizations notary-data) u1) })
    )
    (var-set total-verified (+ (var-get total-verified) u1))
    (ok true)
  )
)

(define-public (create-claim (claim-type (string-ascii 32)) (claim-data (buff 32)) (expiry uint))
  (let
    (
      (claim-id (var-get claim-nonce))
    )
    (asserts! (> expiry stacks-block-height) err-invalid-timestamp)
    (map-set claims
      { claim-id: claim-id }
      {
        claimant: tx-sender,
        claim-type: claim-type,
        claim-data: claim-data,
        verified: false,
        verifier: tx-sender,
        created-at: stacks-block-height,
        expiry: expiry
      }
    )
    (var-set claim-nonce (+ claim-id u1))
    (ok claim-id)
  )
)

(define-public (verify-claim (claim-id uint))
  (let
    (
      (claim (unwrap! (map-get? claims { claim-id: claim-id }) err-not-found))
    )
    (asserts! (is-authorized-notary tx-sender) err-unauthorized)
    (asserts! (not (is-expired (get expiry claim))) err-expired)
    (map-set claims
      { claim-id: claim-id }
      (merge claim { verified: true, verifier: tx-sender })
    )
    (ok true)
  )
)

(define-public (revoke-notarization (notarization-id uint) (reason (string-ascii 128)))
  (let
    (
      (notarization (unwrap! (map-get? notarizations { notarization-id: notarization-id }) err-not-found))
    )
    (asserts! (or (is-eq (get requester notarization) tx-sender)
                  (is-contract-owner))
              err-unauthorized)
    (asserts! (is-eq (get status notarization) status-verified) err-not-verified)
    (map-set notarizations
      { notarization-id: notarization-id }
      (merge notarization { status: status-revoked })
    )
    (map-set revocation-records
      { notarization-id: notarization-id }
      { revoked-by: tx-sender, revoked-at: stacks-block-height, reason: reason }
    )
    (ok true)
  )
)

(define-public (reject-notarization (notarization-id uint))
  (let
    (
      (notarization (unwrap! (map-get? notarizations { notarization-id: notarization-id }) err-not-found))
    )
    (asserts! (is-authorized-notary tx-sender) err-unauthorized)
    (asserts! (is-eq (get status notarization) status-pending) err-not-verified)
    (map-set notarizations
      { notarization-id: notarization-id }
      (merge notarization { status: status-rejected, notary: tx-sender })
    )
    (ok true)
  )
)

(define-public (update-notary-reputation (notary principal) (reputation-delta int))
  (let
    (
      (notary-data (unwrap! (map-get? authorized-notaries { notary: notary }) err-not-found))
      (new-reputation (if (< reputation-delta 0)
                        (if (> (get reputation notary-data) (to-uint (- 0 reputation-delta)))
                          (- (get reputation notary-data) (to-uint (- 0 reputation-delta)))
                          u0)
                        (+ (get reputation notary-data) (to-uint reputation-delta))))
    )
    (asserts! (is-contract-owner) err-owner-only)
    (map-set authorized-notaries
      { notary: notary }
      (merge notary-data { reputation: new-reputation })
    )
    (ok new-reputation)
  )
)

(define-public (deactivate-notary (notary principal))
  (let
    (
      (notary-data (unwrap! (map-get? authorized-notaries { notary: notary }) err-not-found))
    )
    (asserts! (is-contract-owner) err-owner-only)
    (map-set authorized-notaries
      { notary: notary }
      (merge notary-data { active: false })
    )
    (ok true)
  )
)

;; read only functions
(define-read-only (get-notarization (notarization-id uint))
  (ok (map-get? notarizations { notarization-id: notarization-id }))
)

(define-read-only (get-claim (claim-id uint))
  (ok (map-get? claims { claim-id: claim-id }))
)

(define-read-only (get-notary (notary principal))
  (ok (map-get? authorized-notaries { notary: notary }))
)

(define-read-only (get-signature-verification (signature-hash (buff 32)))
  (ok (map-get? signature-verifications { signature-hash: signature-hash }))
)

(define-read-only (get-document-owner (document-hash (buff 32)))
  (ok (map-get? document-owners { document-hash: document-hash }))
)

(define-read-only (get-revocation-record (notarization-id uint))
  (ok (map-get? revocation-records { notarization-id: notarization-id }))
)

(define-read-only (get-total-notarizations)
  (ok (var-get total-notarizations))
)

(define-read-only (get-total-verified)
  (ok (var-get total-verified))
)

(define-read-only (is-notary-active (notary principal))
  (ok (is-authorized-notary notary))
)

