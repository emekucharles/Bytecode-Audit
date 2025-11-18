;; Bytecode Verifier Smart Contract
;; A contract for verifying and managing bytecode submissions with validation rules

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-verified (err u102))
(define-constant err-invalid-bytecode (err u103))
(define-constant err-invalid-hash (err u104))
(define-constant err-unauthorized (err u105))
(define-constant err-invalid-length (err u106))
(define-constant err-invalid-metadata (err u107))
(define-constant err-invalid-principal (err u108))

;; Maximum bytecode length (in bytes)
(define-constant max-bytecode-length u10000)

;; Data Variables
(define-data-var verifier-count uint u0)
(define-data-var total-verifications uint u0)

;; Data Maps
;; Store bytecode verification records
(define-map bytecode-records
    { bytecode-hash: (buff 32) }
    {
        submitter: principal,
        verified: bool,
        verifier: (optional principal),
        block-height: uint,
        metadata: (string-ascii 256)
    }
)

;; Store authorized verifiers
(define-map authorized-verifiers
    { verifier: principal }
    { 
        authorized: bool,
        verification-count: uint
    }
)

;; Store bytecode content (chunked for large bytecodes)
(define-map bytecode-content
    { bytecode-hash: (buff 32) }
    { content: (buff 1024) }
)

;; Read-only functions

;; Get bytecode record by hash
(define-read-only (get-bytecode-record (bytecode-hash (buff 32)))
    (map-get? bytecode-records { bytecode-hash: bytecode-hash })
)

;; Check if bytecode is verified
(define-read-only (is-bytecode-verified (bytecode-hash (buff 32)))
    (match (map-get? bytecode-records { bytecode-hash: bytecode-hash })
        record (ok (get verified record))
        (ok false)
    )
)

;; Check if principal is authorized verifier
(define-read-only (is-authorized-verifier (verifier principal))
    (match (map-get? authorized-verifiers { verifier: verifier })
        auth-record (ok (get authorized auth-record))
        (ok false)
    )
)

;; Get verifier stats
(define-read-only (get-verifier-stats (verifier principal))
    (map-get? authorized-verifiers { verifier: verifier })
)

;; Get total verifications count
(define-read-only (get-total-verifications)
    (ok (var-get total-verifications))
)

;; Get total verifier count
(define-read-only (get-verifier-count)
    (ok (var-get verifier-count))
)

;; Get bytecode content
(define-read-only (get-bytecode-content (bytecode-hash (buff 32)))
    (map-get? bytecode-content { bytecode-hash: bytecode-hash })
)

;; Validate bytecode hash format (check if not empty)
(define-read-only (validate-hash (hash (buff 32)))
    (ok (> (len hash) u0))
)

;; Private validation functions

;; Validate metadata is not empty
(define-private (is-valid-metadata (metadata (string-ascii 256)))
    (> (len metadata) u0)
)

;; Validate hash is not empty
(define-private (is-valid-hash (hash (buff 32)))
    (is-eq (len hash) u32)
)

;; Validate principal is not contract itself
(define-private (is-valid-verifier-principal (verifier principal))
    (not (is-eq verifier (as-contract tx-sender)))
)

;; Public functions

;; Submit bytecode for verification
(define-public (submit-bytecode 
    (bytecode (buff 1024))
    (metadata (string-ascii 256)))
    (let
        (
            (bytecode-hash (sha256 bytecode))
            (bytecode-len (len bytecode))
        )
        ;; Validate metadata
        (asserts! (is-valid-metadata metadata) err-invalid-metadata)
        
        ;; Validate bytecode length
        (asserts! (<= bytecode-len max-bytecode-length) err-invalid-length)
        
        ;; Check if bytecode already exists
        (asserts! (is-none (map-get? bytecode-records { bytecode-hash: bytecode-hash }))
            err-already-verified)
        
        ;; Store bytecode record
        (map-set bytecode-records
            { bytecode-hash: bytecode-hash }
            {
                submitter: tx-sender,
                verified: false,
                verifier: none,
                block-height: stacks-block-height,
                metadata: metadata
            }
        )
        
        ;; Store bytecode content
        (map-set bytecode-content
            { bytecode-hash: bytecode-hash }
            { content: bytecode }
        )
        
        (ok bytecode-hash)
    )
)

;; Verify bytecode (only authorized verifiers)
(define-public (verify-bytecode (bytecode-hash (buff 32)))
    (let
        (
            (record (unwrap! (map-get? bytecode-records { bytecode-hash: bytecode-hash })
                err-not-found))
            (verifier-auth (unwrap! (map-get? authorized-verifiers { verifier: tx-sender })
                err-unauthorized))
        )
        ;; Validate hash format
        (asserts! (is-valid-hash bytecode-hash) err-invalid-hash)
        
        ;; Check if caller is authorized
        (asserts! (get authorized verifier-auth) err-unauthorized)
        
        ;; Check if not already verified
        (asserts! (not (get verified record)) err-already-verified)
        
        ;; Update bytecode record as verified
        (map-set bytecode-records
            { bytecode-hash: bytecode-hash }
            (merge record {
                verified: true,
                verifier: (some tx-sender)
            })
        )
        
        ;; Update verifier stats
        (map-set authorized-verifiers
            { verifier: tx-sender }
            (merge verifier-auth {
                verification-count: (+ (get verification-count verifier-auth) u1)
            })
        )
        
        ;; Increment total verifications
        (var-set total-verifications (+ (var-get total-verifications) u1))
        
        (ok true)
    )
)

;; Revoke verification (only contract owner)
(define-public (revoke-verification (bytecode-hash (buff 32)))
    (let
        (
            (record (unwrap! (map-get? bytecode-records { bytecode-hash: bytecode-hash })
                err-not-found))
        )
        ;; Validate hash format
        (asserts! (is-valid-hash bytecode-hash) err-invalid-hash)
        
        ;; Check if caller is contract owner
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        ;; Update record to unverified
        (map-set bytecode-records
            { bytecode-hash: bytecode-hash }
            (merge record {
                verified: false,
                verifier: none
            })
        )
        
        (ok true)
    )
)

;; Add authorized verifier (only contract owner)
(define-public (add-verifier (verifier principal))
    (begin
        ;; Validate principal
        (asserts! (is-valid-verifier-principal verifier) err-invalid-principal)
        
        ;; Check if caller is contract owner
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        ;; Add verifier
        (map-set authorized-verifiers
            { verifier: verifier }
            {
                authorized: true,
                verification-count: u0
            }
        )
        
        ;; Increment verifier count
        (var-set verifier-count (+ (var-get verifier-count) u1))
        
        (ok true)
    )
)

;; Remove authorized verifier (only contract owner)
(define-public (remove-verifier (verifier principal))
    (let
        (
            (verifier-record (unwrap! (map-get? authorized-verifiers { verifier: verifier })
                err-not-found))
        )
        ;; Validate principal
        (asserts! (is-valid-verifier-principal verifier) err-invalid-principal)
        
        ;; Check if caller is contract owner
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        ;; Update verifier authorization status
        (map-set authorized-verifiers
            { verifier: verifier }
            (merge verifier-record { authorized: false })
        )
        
        (ok true)
    )
)

;; Delete bytecode record (only owner or submitter)
(define-public (delete-bytecode (bytecode-hash (buff 32)))
    (let
        (
            (record (unwrap! (map-get? bytecode-records { bytecode-hash: bytecode-hash })
                err-not-found))
        )
        ;; Validate hash format
        (asserts! (is-valid-hash bytecode-hash) err-invalid-hash)
        
        ;; Check if caller is owner or submitter
        (asserts! (or (is-eq tx-sender contract-owner) 
                     (is-eq tx-sender (get submitter record)))
            err-unauthorized)
        
        ;; Delete bytecode record
        (map-delete bytecode-records { bytecode-hash: bytecode-hash })
        
        ;; Delete bytecode content
        (map-delete bytecode-content { bytecode-hash: bytecode-hash })
        
        (ok true)
    )
)

;; Initialize contract with owner as first verifier
(begin
    (map-set authorized-verifiers
        { verifier: contract-owner }
        {
            authorized: true,
            verification-count: u0
        }
    )
    (var-set verifier-count u1)
)