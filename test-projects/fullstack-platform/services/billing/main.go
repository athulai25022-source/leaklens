package main

import "net/http"

// FAKE credential for testing
const billingApiSecret = "FAKE9f8e7d6c5b4a3928170615aZyXwV"

func main() {
	http.ListenAndServe(":8080", nil)
}
