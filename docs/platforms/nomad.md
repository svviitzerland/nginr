# Nomad

Put one tag on your service. You need no Consul.

> [!NOTE]
> This is experimental, so how it is set up may still change.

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

[All options](README.md#options) work as tags. [Popular apps](README.md#popular-apps) says what Nextcloud, Home Assistant and others need.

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

## Limits

- Run one nginr. Several share their certificates only in Kubernetes (yet)

[← All guides](../README.md)
