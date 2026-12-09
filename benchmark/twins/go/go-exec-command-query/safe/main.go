package main

import (
	"net/http"
	"os/exec"
)

func run(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("uptime").Output()
	_, _ = w.Write(out)
}
