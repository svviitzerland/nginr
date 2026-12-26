# nginr for all services of a Nomad cluster. Experimental.
#
#   nomad job run nginr.nomad.hcl
#
# With ACLs it needs to read services and allocations:
#
#   echo 'namespace "*" { policy = "read" }' | nomad acl policy apply -namespace default -job nginr nginr -
#
# A job of yours says in the tags of its service what it wants:
#
#   service {
#     provider = "nomad"
#     name     = "my-app"
#     port     = "http"
#     tags     = ["nginr=app.example.com"]
#   }
job "nginr" {
  group "nginr" {
    network {
      port "http" { static = 80 }
      port "https" { static = 443 }
    }

    # the certificates stay when the job is updated
    ephemeral_disk {
      sticky  = true
      migrate = true
    }

    task "nginr" {
      driver = "docker"

      config {
        image = "nginrhq/nginr:latest"
        ports = ["http", "https"]
        args  = ["run", "--config", "/local/Nginrfile"]
      }

      env {
        NGINR_DATA = "/alloc/data"
      }

      # what nginr may ask Nomad with
      identity {
        file = true
      }

      template {
        destination = "local/Nginrfile"
        change_mode = "restart"
        data        = <<-EOF
          {
            email you@example.com
            nomad
          }
        EOF
      }

      resources {
        cpu    = 200
        memory = 128
      }
    }
  }
}
