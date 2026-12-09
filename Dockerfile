FROM golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80 AS builder
WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -a -o modelgate .

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /workspace/modelgate /usr/local/bin/modelgate
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["modelgate"]
