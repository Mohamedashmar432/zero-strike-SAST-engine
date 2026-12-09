package main

import (
	"net/http"
	"os/exec"
	"strconv"
)

func run(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("n"))
	if err != nil {
		return
	}
	out, _ := exec.Command("sleep", strconv.Itoa(n)).Output()
	_, _ = w.Write(out)
}
