FROM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src
COPY go.mod main.go main_test.go ./
ENV CGO_ENABLED=0
RUN go test ./... && go build -trimpath -buildvcs=false -ldflags='-s -w' -o /gate .

FROM scratch
COPY --from=build /gate /gate
USER 65532:65532
ENTRYPOINT ["/gate"]
