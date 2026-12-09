package main

import (
	"net/http"
	"os/exec"
)

func run(w http.ResponseWriter, r *http.Request) {
	n := r.URL.Query().Get("n")
	out, _ := exec.Command("sleep", n).Output() // zs-expect: CWE-78 ZS-GO-001
	_, _ = w.Write(out)
}
