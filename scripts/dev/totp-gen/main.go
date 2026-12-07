package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"zproxy/internal/master/auth"
)

func main() {
	secretB32 := flag.String("secret", "", "base32-encoded TOTP secret")
	offsetSec := flag.Int64("offset", 0, "time offset in seconds relative to now")
	flag.Parse()

	if *secretB32 == "" {
		fmt.Fprintln(os.Stderr, "totp-gen: -secret is required")
		os.Exit(1)
	}
	secret, err := auth.DecodeTOTPSecret(*secretB32)
	if err != nil {
		fmt.Fprintln(os.Stderr, "totp-gen:", err)
		os.Exit(1)
	}
	t := time.Now().Add(time.Duration(*offsetSec) * time.Second)
	fmt.Println(auth.GenerateTOTP(secret, t))
}
