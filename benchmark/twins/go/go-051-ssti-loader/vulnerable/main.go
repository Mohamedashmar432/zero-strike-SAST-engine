package main

import (
	"net/http"
	"text/template"
)

func render(w http.ResponseWriter, r *http.Request) {
	text := r.URL.Query().Get("tpl")
	t, err := template.New("page").Parse(text) // zs-expect: CWE-1336 ZS-GO-051
	if err != nil {
		return
	}
	_ = t.Execute(w, nil)
}
