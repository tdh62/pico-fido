APP_NAME=commission-web

.PHONY: build run test clean

build:
	GO111MODULE=on go build -o bin/$(APP_NAME) ./

run:
	GO111MODULE=on go run ./

test:
	GO111MODULE=on go test ./...

clean:
	rm -rf bin out
