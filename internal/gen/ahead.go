package gen

import "iter"

// ahead calls run for each key on a goroutine of its own and gives the results in the
// order of the keys, whichever is done first. At most n results are being made or waiting
// to be taken; with n 1 a job is begun only when its result is asked for. next is called
// at most once for each key. After stop no job is begun; those that run end by themselves.
func ahead[K, V any](n int, keys iter.Seq[K], run func(K) V) (next func() V, stop func()) {
	results := make(chan chan V, n-1)
	quit := make(chan struct{})
	go func() {
		for k := range keys {
			result := make(chan V, 1) // holds the result, so that a job ends when nobody takes it
			select {
			case results <- result:
			case <-quit:
				return
			}
			go func() { result <- run(k) }()
		}
	}()
	return func() V { return <-<-results }, func() { close(quit) }
}
