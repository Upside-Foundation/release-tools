package submission

import "fmt"

// WithTerminalRequest holds the outbox and recovery journal locks while a caller
// retires redundant transport data. It never removes signing/broadcast history.
// The callback must not call back into this Store. Stop services first; another
// unresolved request or recovery operation prevents retirement.
func (s *Store) WithTerminalRequest(pin string, fn func(Record) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.enter()
	if err != nil {
		return err
	}
	defer release()
	if !digest(pin) || fn == nil {
		return fmt.Errorf("selected request and retirement callback required")
	}
	if err = s.submissionEnabled(); err != nil {
		return err
	}
	if s.state.Pending != nil {
		return fmt.Errorf("outbox has an unresolved request; retain transport data")
	}
	history, err := s.completeHistory()
	if err != nil {
		return err
	}
	for _, record := range history {
		if record.RequestSHA256 == pin {
			if record.Phase != "confirmed" && record.Phase != "failed" && record.Phase != "expired" {
				return fmt.Errorf("request has no terminal outcome")
			}
			return fn(cloneRecord(record))
		}
	}
	return fmt.Errorf("selected request absent from retained terminal history")
}
