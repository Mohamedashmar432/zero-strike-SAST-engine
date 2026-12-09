package main

import (
	"log"
	"net/http"
	"text/template"
)

func render(w http.ResponseWriter, r *http.Request) {
	text := r.URL.Query().Get("tpl")
	log.Println(text)
	t, err := template.New("page").Parse("hello {{.}}")
	if err != nil {
		return
	}
	_ = t.Execute(w, nil)
}
