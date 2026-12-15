build:
	go build -trimpath -ldflags="-s -w" -o sshkeygen main.go

mod:
	go mod tidy
