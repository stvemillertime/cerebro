package transform

// BlowfishBuilt is the number of Blowfish key schedules built so far, for the tests.
func BlowfishBuilt() int64 { return blowfishBuilt.Load() }
