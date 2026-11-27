FROM docker.io/library/golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY src ./src
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /phantasma ./src/cmd/phantasma

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /phantasma /phantasma
EXPOSE 8443 8081
ENTRYPOINT ["/phantasma"]
