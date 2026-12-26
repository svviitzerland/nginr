# Nomad (experimental)

Put one tag on your service. You need no Consul.

## Set it up

Take the [job file](../../docker/nginr.nomad.hcl), put your email in it and start it with `nomad job run nginr.nomad.hcl`. nginr asks Nomad through the socket every job has. If your cluster uses ACLs, the file says which rights it needs.

## Put an app online

```hcl
service {
  provider = "nomad"
  name     = "my-app"
  port     = "http"
  tags     = ["nginr=app.example.com", "nginr.limit-rps=10"]
}
```

Several instances share the visitors by themselves.

## nginr outside of Nomad

Write the address of Nomad:

```nginr
{
	nomad https://10.0.0.1:4646 {
		token_file /etc/nginr/nomad.token
		ca_file /etc/nginr/nomad-ca.pem
		namespace web
	}
}
```

## Updates

Nomad lists an instance as soon as it starts. nginr waits until Nomad says it is healthy, so a new version gets no visitors before it can answer. For that the token needs `read-job`.

[All options](README.md#options) work here. [Popular apps](README.md#popular-apps) says what Nextcloud, Home Assistant and others need.

## Limits

Run one nginr. Several do not share their certificates outside of Kubernetes (yet).
