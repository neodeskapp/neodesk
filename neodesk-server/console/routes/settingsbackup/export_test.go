package settingsbackup

// SetMaxUpload sets the largest backup a restore takes and returns a
// function that puts the old limit back.
func SetMaxUpload(n int64) (restore func()) {
	old := maxUpload
	maxUpload = n
	return func() { maxUpload = old }
}
