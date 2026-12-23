FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/relaytrace ./cmd/relaytrace

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/relaytrace /usr/local/bin/relaytrace
USER nonroot:nonroot
EXPOSE 8771
ENTRYPOINT ["/usr/local/bin/relaytrace"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8771", "-listen-any"]
