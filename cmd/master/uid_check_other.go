//go:build !unix

package main

func checkDataDirOwner(_, _ string) error { return nil }
