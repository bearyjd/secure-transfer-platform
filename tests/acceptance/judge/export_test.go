package judge

import "time"

// SetDeadline changes how long the rest of a run may take, for the judge's own
// tests, which wait out one step of a run and not those before it.
func (r *Running) SetDeadline(limit time.Duration) { r.limit = limit }
