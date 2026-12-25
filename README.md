# Nuvion Go example: payout desk

A small web app on the Nuvion **sandbox**, built with [nuvion-go](https://github.com/umohpyro/nuvion-go) and the Go
standard library. Unofficial, not endorsed by Nuvion.

Live: <https://nuvion-go.umoh.name.ng> (sandbox keys only)

- Lists account balances and recent transfers.
- Sends money with `Transfers.Send`: the reference is made with the form, so sending it twice pays once.
- Receives webhooks at `/webhooks` and shows only those signed with your secret (`VerifyWebhook`).

```sh
go run .   # http://localhost:8080
```

Paste a sandbox secret key in the page. It is sealed in an `httpOnly` cookie for eight hours; the server stores no
keys. A restart signs everyone out, and webhooks are kept in memory (the latest 200).
