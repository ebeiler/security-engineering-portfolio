provider "docker" {
  context = "rootless"
}

resource "docker_image" "nginx" {
  name = "ghcr.io/nginx/nginx-unprivileged@sha256:d3d7e054d8e0821a11d8360f4d67c6d3c7d919805a64708d46df6de28c5293cf"
}

resource "docker_container" "nginx" {
  name  = "playground-nginx"
  image = docker_image.nginx.image_id

  memory      = 128
  memory_swap = 256
  cpus        = "0.5"
  privileged  = false
  read_only   = true

  tmpfs = {
    "/tmp" = "rw,noexec,nosuid,nodev,size=16m,mode=1777"
  }

  security_opts = [
    "no-new-privileges:true"
  ]

  capabilities {
    drop = ["ALL"]
  }

  ports {
    internal = 8080
    external = 8080
    ip       = "127.0.0.1"
  }
}
