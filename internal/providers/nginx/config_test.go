package nginx

import (
	"reflect"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func TestReferences(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		// Shaped like Harbor's proxy configuration.
		"/etc/nginx/nginx.conf": `
worker_processes auto;
http {
  upstream core { server core:8080; }
  upstream portal {
    server portal:8080 max_fails=3;   # weighted
  }
  server {
    listen 8080;
    location / { proxy_pass http://portal/; }
    location /api/ { proxy_pass http://core/api/; }
    location /v2/ { proxy_pass http://registry:5000/v2/; }
    location /dyn/ { proxy_pass http://$backend; }
    location /sock/ { proxy_pass http://unix:/tmp/app.sock:/; }
    location /self/ { proxy_pass http://127.0.0.1:9000; }
  }
}`,
		"/etc/nginx/conf.d/app.conf": `server { location /grpc { grpc_pass grpcs://orders:9443; } location ~ \.php$ { fastcgi_pass "php-fpm:9000"; } }`,
	}
	got := References(files)
	want := []model.HostReference{
		{Kind: "nginx", Where: "upstream core in /etc/nginx/nginx.conf", Host: "core", Port: 8080},
		{Kind: "nginx", Where: "upstream portal in /etc/nginx/nginx.conf", Host: "portal", Port: 8080},
		{Kind: "nginx", Where: "grpc_pass in /etc/nginx/conf.d/app.conf", Scheme: "grpcs", Host: "orders", Port: 9443},
		{Kind: "nginx", Where: "fastcgi_pass in /etc/nginx/conf.d/app.conf", Scheme: "fastcgi", Host: "php-fpm", Port: 9000},
		{Kind: "nginx", Where: "proxy_pass in /etc/nginx/nginx.conf", Scheme: "http", Host: "registry", Port: 5000},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestReferencesNoBackends(t *testing.T) {
	t.Parallel()
	if got := References(map[string]string{"/etc/nginx/nginx.conf": "http { server { root /usr/share/nginx/html; } }"}); len(got) != 0 {
		t.Errorf("static site has no backends, got %+v", got)
	}
	if got := References(map[string]string{"/etc/nginx/broken.conf": "upstream x { server"}); len(got) != 0 {
		t.Errorf("unterminated config: %+v", got)
	}
}
