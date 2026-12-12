FROM docker.io/library/golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY src ./src
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /phantasma ./src/cmd/phantasma

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /phantasma /phantasma
EXPOSE 8443 8081
ENTRYPOINT ["/phantasma"]
