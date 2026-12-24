ProxyRequests Off
ProxyPass "/.well-known/jessi-direct" "http://127.0.0.1:18082/direct" timeout=20
<LocationMatch "^/\.well-known/jessi-direct$">
    Require method POST
    RequestHeader set X-Jessi-Peer "expr=%{CONN_REMOTE_ADDR}"
    LimitRequestBody 1024
</LocationMatch>
