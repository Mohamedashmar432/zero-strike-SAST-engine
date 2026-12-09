package main

import (
	"archive/zip"
	"log"
)

func extract(dest, src string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		log.Println(dest, f.Name)
	}
	return nil
}
