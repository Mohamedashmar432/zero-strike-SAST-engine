package main

import (
	"net/http"
	"os/exec"
)

func run(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("cmd")
	out, _ := exec.Command(name).Output() // zs-expect: CWE-78 ZS-GO-001
	_, _ = w.Write(out)
}
