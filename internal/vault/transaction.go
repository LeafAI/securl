package vault

// Transaction reads a consistent snapshot under the same cross-process lock as
// CompareAndSwap. get returns a private copy, or nil for a missing entry.
// The callback may return changes (nil values delete keys) or nil for a read.
// It must not call back into the vault. All buffers belong to the transaction
// and are wiped on return, including on an aborted or failed write.
func (v *Vault) Transaction(fn func(get func(string) []byte) (map[string][]byte, error)) error {
	return v.open(func() error {
		return v.withFileLock(func() error {
			if err := v.syncLocked(); err != nil {
				return err
			}
			var copies [][]byte
			defer func() {
				for _, b := range copies {
					wipe(b)
				}
			}()
			changes, err := fn(func(key string) []byte {
				b, ok := v.entries[key]
				if !ok {
					return nil
				}
				buf := append([]byte{}, b...)
				copies = append(copies, buf)
				return buf
			})
			defer func() {
				for _, b := range changes {
					wipe(b)
				}
			}()
			if err != nil || len(changes) == 0 {
				return err
			}
			previous := make(map[string][]byte, len(changes))
			for k, b := range changes {
				if old, ok := v.entries[k]; ok {
					previous[k] = old
				}
				if b == nil {
					delete(v.entries, k)
				} else {
					v.entries[k] = append([]byte{}, b...)
				}
			}
			if err := v.saveDataLocked(); err != nil {
				for k := range changes {
					wipe(v.entries[k])
					delete(v.entries, k)
				}
				for k, b := range previous {
					v.entries[k] = b
				}
				return err
			}
			for _, b := range previous {
				wipe(b)
			}
			return nil
		})
	})
}
