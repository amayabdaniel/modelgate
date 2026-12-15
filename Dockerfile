FROM golang:1.26@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS builder
WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -a -o modelgate .

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /workspace/modelgate /usr/local/bin/modelgate
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["modelgate"]
