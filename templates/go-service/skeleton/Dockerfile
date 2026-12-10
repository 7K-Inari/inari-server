FROM golang:{{ .Values.goVersion }} AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -o /out/service .

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/service /service
EXPOSE {{ .Values.port }}
USER nonroot
ENTRYPOINT ["/service"]
