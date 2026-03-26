;; dopers-portfolio-manager

;; Primary administrative principal
(define-constant ADMIN_AUTHORITY tx-sender)

;; Error code definitions
(define-constant ERR_ENTRY_MISSING (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_STRING (err u403))
(define-constant ERR_INVALID_NUMBER (err u404))
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_INVALID_LOCATION (err u406))
(define-constant ERR_ACTION_BLOCKED (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_INVALID_VERIFICATION (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_MONITOR_EXISTS (err u411))
(define-constant ERR_MONITOR_MISSING (err u412))

;; Counter for sequential entry identification
(define-data-var entry-counter uint u0)

;; Storage for entry metadata and properties
(define-map vault-storage
  { entry-id: uint }
  {
    label: (string-ascii 64),
    owner: principal,
    value-amount: uint,
    created-at: uint,
    location-code: (string-ascii 32),
    extra-info: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Permission management system
(define-map permission-map
  { entry-id: uint, user: principal }
  { 
    granted: bool,
    granted-by: principal,
    granted-at: uint
  }
)

;; Monitoring activity tracker
(define-map monitor-map
  { watcher: principal, entry-id: uint }
  {
    started-at: uint,
    last-check: uint
  }
)


;; Remove user permission from entry
(define-public (remove-permission (entry-id uint) (user principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-map { entry-id: entry-id, user: user }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (entry-registered? entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq user tx-sender)) ERR_INVALID_VERIFICATION)

    (map-delete permission-map { entry-id: entry-id, user: user })
    (if (being-monitored? entry-id user)
      (map-delete monitor-map { watcher: user, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Perform verification check with code validation
(define-public (verify-operation (entry-id uint) (code uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-map { entry-id: entry-id, user: tx-sender }) ERR_PERMISSION_DENIED))
      (hash-result (+ entry-id block-height (get value-amount entry-data)))
    )
    (asserts! (entry-registered? entry-id) ERR_ENTRY_MISSING)
    (asserts! (user-has-permission? entry-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-label) u0) ERR_INVALID_STRING)
    (asserts! (< (len operation-label) u33) ERR_INVALID_STRING)
    (asserts! (> code u0) ERR_INVALID_VERIFICATION)

    (asserts! (is-eq (mod hash-result u1000) (mod code u1000)) ERR_INVALID_VERIFICATION)

    (map-set permission-map
      { entry-id: entry-id, user: tx-sender }
      (merge perm-data { granted-at: block-height })
    )

    (ok hash-result)
  )
)

;; Record audit log entry
(define-public (log-audit (entry-id uint) (log-type (string-ascii 32)) (message (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-registered? entry-id) ERR_ENTRY_MISSING)
    (asserts! (user-has-permission? entry-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len log-type) u0) ERR_INVALID_STRING)
    (asserts! (< (len log-type) u33) ERR_INVALID_STRING)
    (asserts! (> (len message) u0) ERR_INVALID_STRING)
    (asserts! (< (len message) u97) ERR_INVALID_STRING)

    (map-set permission-map
      { entry-id: entry-id, user: tx-sender }
      { 
        granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )

    (ok block-height)
  )
)

;; Read-only function to check permission status
(define-read-only (check-permission (entry-id uint) (user principal))
  (ok (user-has-permission? entry-id user))
)

;; Create new vault entry with full metadata
(define-public (create-entry (label (string-ascii 64)) (value uint) (location (string-ascii 32)) 
                             (extra (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_STRING)
    (asserts! (< (len label) u65) ERR_INVALID_STRING)
    (asserts! (> value u0) ERR_INVALID_NUMBER)
    (asserts! (< value u1000000000) ERR_INVALID_NUMBER)
    (asserts! (> (len location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len extra) u0) ERR_INVALID_STRING)
    (asserts! (< (len extra) u129) ERR_INVALID_STRING)
    (asserts! (check-tags-valid tags) ERR_INVALID_STRING)

    (map-insert vault-storage
      { entry-id: next-id }
      {
        label: label,
        owner: tx-sender,
        value-amount: value,
        created-at: block-height,
        location-code: location,
        extra-info: extra,
        tag-list: tags
      }
    )

    (map-insert permission-map
      { entry-id: next-id, user: tx-sender }
      { 
        granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (var-set entry-counter next-id)
    (ok next-id)
  )
)

;; Update existing entry metadata
(define-public (update-entry (entry-id uint) (new-label (string-ascii 64)) (new-value uint) 
                             (new-location (string-ascii 32)) (new-extra (string-ascii 128)) 
                             (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-registered? entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get owner entry-data) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-label) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-label) u65) ERR_INVALID_STRING)
    (asserts! (> new-value u0) ERR_INVALID_NUMBER)
    (asserts! (< new-value u1000000000) ERR_INVALID_NUMBER)
    (asserts! (> (len new-location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len new-location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len new-extra) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-extra) u129) ERR_INVALID_STRING)
    (asserts! (check-tags-valid new-tags) ERR_INVALID_STRING)

    (map-set vault-storage
      { entry-id: entry-id }
      (merge entry-data { 
        label: new-label, 
        value-amount: new-value, 
        location-code: new-location, 
        extra-info: new-extra, 
        tag-list: new-tags 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to different principal
(define-public (transfer-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-registered? entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_VERIFICATION)
    (asserts! (valid-principal? new-owner) ERR_INVALID_ADDRESS)

    (map-set vault-storage
      { entry-id: entry-id }
      (merge entry-data { owner: new-owner })
    )

    (map-set permission-map
      { entry-id: entry-id, user: new-owner }
      {
        granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Validate entry data integrity
(define-public (validate-integrity (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (owner-perm (map-get? permission-map { entry-id: entry-id, user: (get owner entry-data) }))
    )
    (asserts! (entry-registered? entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner? entry-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some owner-perm) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len (get label entry-data)) u0) (< (len (get label entry-data)) u65)) ERR_INVALID_STRING)
    (asserts! (and (> (get value-amount entry-data) u0) (< (get value-amount entry-data) u1000000000)) ERR_INVALID_NUMBER)
    (asserts! (and (> (len (get location-code entry-data)) u0) (< (len (get location-code entry-data)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get extra-info entry-data)) u0) (< (len (get extra-info entry-data)) u129)) ERR_INVALID_STRING)
    (asserts! (check-tags-valid (get tag-list entry-data)) ERR_INVALID_STRING)

    (ok true)
  )
)

;; Administrative override for ownership transfer
(define-public (admin-transfer (entry-id uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender ADMIN_AUTHORITY) ERR_NOT_AUTHORIZED)
    (asserts! (entry-registered? entry-id) ERR_ENTRY_MISSING)
    (asserts! (valid-principal? new-owner) ERR_INVALID_ADDRESS)
    (asserts! (> (len reason) u0) ERR_INVALID_STRING)
    (asserts! (< (len reason) u65) ERR_INVALID_STRING)
    (asserts! (not (is-eq new-owner (get owner entry-data))) ERR_INVALID_VERIFICATION)

    (map-set vault-storage
      { entry-id: entry-id }
      (merge entry-data { owner: new-owner })
    )

    (map-set permission-map
      { entry-id: entry-id, user: new-owner }
      {
        granted: true,
        granted-by: ADMIN_AUTHORITY,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Helper to validate single tag format
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Helper to validate entire tag collection
(define-private (check-tags-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; Helper to check principal validity
(define-private (valid-principal? (user principal))
  (not (is-eq user 'ST000000000000000000002AMW42H))
)

;; Helper to check if entry exists
(define-private (entry-registered? (entry-id uint))
  (is-some (map-get? vault-storage { entry-id: entry-id }))
)

;; Helper to verify ownership
(define-private (is-owner? (entry-id uint) (user principal))
  (match (map-get? vault-storage { entry-id: entry-id })
    entry-data (is-eq (get owner entry-data) user)
    false
  )
)

;; Helper to check user permissions
(define-private (user-has-permission? (entry-id uint) (user principal))
  (match (map-get? permission-map { entry-id: entry-id, user: user })
    perm-data (get granted perm-data)
    false
  )
)

;; Helper to check monitoring status
(define-private (being-monitored? (entry-id uint) (watcher principal))
  (is-some (map-get? monitor-map { watcher: watcher, entry-id: entry-id }))
)

;; Helper to get value amount
(define-private (get-value-amount (entry-id uint))
  (default-to u0 
    (get value-amount 
      (map-get? vault-storage { entry-id: entry-id })
    )
  )
)

