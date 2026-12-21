package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
)

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:8443")
	if err != nil {
		panic(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			panic(err)
		}
		go func(c net.Conn) {
			defer c.Close()
			s := tls.Server(c, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				fmt.Printf("sni=%q ech=%t exts=%x\n", h.ServerName, slices.Contains(h.Extensions, 0xfe0d), h.Extensions)
				return nil, errors.New("stop")
			}})
			_ = s.Handshake()
		}(c)
	}
}
