build:
	go build -trimpath -ldflags="-s -w" -o sshkeygen .

mod:
	go mod tidy
