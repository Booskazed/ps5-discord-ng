#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "qr_svg.h"
#include "remote_auth.h"
#include "setup_http.h"
#include "vault.h"
#include "version.h"

typedef struct notify_request { char u[45]; char message[3075]; } notify_request_t;
int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

static void ps5_notify(const char *fmt, ...) {
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(req.message, sizeof(req.message), fmt, ap);
    va_end(ap);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static void get_lan_ip(char *out, size_t cap) {
    snprintf(out, cap, "<ps5-ip>");
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0 || !ifa) return;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        if ((ip >> 24) == 127 || ip == 0) continue;
        inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap);
        break;
    }
    freeifaddrs(ifa);
}

static const char SETUP_HTML[] =
"<!doctype html><html><head><meta charset='utf-8'>"
"<meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>PS5 Discord NG Setup</title>"
"<style>"
"body{margin:0;background:#1e1f22;color:#f2f3f5;font-family:-apple-system,Segoe UI,Roboto,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh}"
".card{background:#2b2d31;border-radius:12px;padding:28px;max-width:400px;width:90%;box-shadow:0 8px 30px rgba(0,0,0,.45);text-align:center}"
"h1{margin:0 0 8px;font-size:22px}p{color:#b5bac1;font-size:14px;line-height:1.45}"
"#qrbox{background:#fff;border-radius:10px;padding:12px;display:inline-block;margin:14px auto;min-width:220px;min-height:220px}"
"#qrbox img{display:block;width:220px;height:220px}"
".btn{display:inline-block;background:#5865f2;color:#fff;border:0;border-radius:6px;padding:10px 18px;font-size:14px;font-weight:600;cursor:pointer;text-decoration:none;margin:6px 4px}"
".btn:hover{background:#4752c4}.btn.sec{background:#4e5058}.btn:disabled{opacity:.45;cursor:not-allowed}"
"#status{margin:12px 0;font-weight:600;color:#dbdee1}"
"details{margin-top:18px;text-align:left;border-top:1px solid #3f4147;padding-top:12px}"
"summary{cursor:pointer;color:#949ba4;font-size:13px}"
"input{width:100%;box-sizing:border-box;background:#1e1f22;color:#f2f3f5;border:1px solid #3f4147;border-radius:6px;padding:10px;margin:8px 0;font-size:13px}"
"</style></head><body><div class='card'>"
"<h1>PS5 Discord NG</h1>"
"<p>Sign in with the Discord app. Your token is encrypted on-console and this setup page closes automatically.</p>"
"<div id='status'>Connecting to Discord...</div>"
"<div id='capbox' style='display:none;margin:12px auto'><div id='hc' style='display:inline-block'></div></div>"
"<div id='qrbox' style='display:none'><img id='qrimg' alt='Discord QR'></div><br>"
"<a id='openapp' class='btn' style='display:none' target='_blank'>Open in Discord App</a>"
"<button class='btn sec' onclick='startQR()'>Refresh QR</button>"
"<details><summary>Or paste token manually</summary>"
"<div style='background:rgba(242,63,67,.12);border:1px solid #f23f43;border-radius:8px;padding:10px 12px;margin:10px 0'>"
"<p style='color:#f23f43;font-weight:700;margin:0 0 6px'>Pasting a token can get your Discord account disabled.</p>"
"<p style='margin:0'>A token copied from a browser is that browser's login. When the console uses it too, Discord can treat it as stolen and lock the account. "
"Use the QR code instead. Only paste a token if QR sign-in keeps failing.</p></div>"
"<label style='display:flex;gap:8px;align-items:flex-start;font-size:13px;color:#dbdee1;margin:8px 0'>"
"<input id='ack' type='checkbox' style='width:auto;margin:2px 0 0' onchange='document.getElementById(\"savetok\").disabled=!this.checked'>"
"I understand my Discord account may be disabled</label>"
"<input id='tok' type='password' placeholder='Discord user token'>"
"<button id='savetok' class='btn' onclick='saveManual()' disabled>Save Token</button>"
"</details><p style='margin-top:14px;font-size:11px;color:#72767d'>ps5-discord-ng " DNG_VERSION_FULL "</p></div><script>"
"let lastUrl='',capKey='',capSent=false,hcLoad=null;"
"function loadHC(){if(!hcLoad)hcLoad=new Promise((ok,bad)=>{window.hcOnload=ok;const s=document.createElement('script');"
"s.src='https://js.hcaptcha.com/1/api.js?render=explicit&onload=hcOnload&recaptchacompat=off';s.async=true;"
"s.onerror=()=>{hcLoad=null;bad();};document.head.appendChild(s);});return hcLoad;}"
"async function showCaptcha(st){const r=await fetch('/api/qr/captcha');if(!r.ok)return;const c=await r.json();"
"const k=c.sitekey+'|'+c.rqdata;if(k===capKey)return;capKey=k;capSent=false;"
"const box=document.getElementById('capbox');box.innerHTML=\"<div id='hc' style='display:inline-block'></div>\";box.style.display='block';"
"try{await loadHC();}catch(e){st.textContent='Could not load the CAPTCHA. Check your connection, then click Refresh QR.';return;}"
"const id=hcaptcha.render('hc',{sitekey:c.sitekey,theme:'dark',callback:async t=>{capSent=true;box.style.display='none';"
"st.textContent='Checking CAPTCHA with Discord...';await fetch('/api/qr/captcha',{method:'POST',body:t});}});"
"if(c.rqdata)hcaptcha.setData(id,{rqdata:c.rqdata});}"
"async function startQR(){lastUrl='';capKey='';capSent=false;document.getElementById('status').textContent='Connecting to Discord...';"
"document.getElementById('qrbox').style.display='none';document.getElementById('openapp').style.display='none';"
"document.getElementById('capbox').style.display='none';"
"await fetch('/api/qr/start',{method:'POST'});}"
"function waitPanel(){setTimeout(async()=>{try{const r=await fetch('/api/status');if(r.ok){location.reload();return;}}catch(e){}waitPanel();},1000);}"
"async function poll(){try{const r=await fetch('/api/qr/status');if(r.status===404){location.reload();return;}const d=await r.json();"
"const st=document.getElementById('status');"
"if(d.state!==7)document.getElementById('capbox').style.display='none';"
"if(d.state===7){st.style.color='';st.textContent='Discord wants to check you are human. Solve the CAPTCHA below.';"
"document.getElementById('qrbox').style.display='none';document.getElementById('openapp').style.display='none';showCaptcha(st);}"
"else if(d.state===3&&capSent){st.textContent='Checking CAPTCHA with Discord...';}"
"else if(d.state===1){st.textContent='Generating RSA-2048 key & connecting...';}"
"else if(d.state===2){st.textContent='Scan with Discord mobile app (or tap Open below)';"
"if(d.qr_url&&d.qr_url!==lastUrl){lastUrl=d.qr_url;"
"document.getElementById('qrimg').src='/api/qr.svg?t='+Date.now();"
"document.getElementById('qrbox').style.display='inline-block';"
"const a=document.getElementById('openapp');a.href=d.qr_url;a.style.display='inline-block';}}"
"else if(d.state===3){st.textContent='Scanned as '+d.username+' — tap Log In on your phone!';}"
"else if(d.state===4){st.style.color='#23a559';st.textContent='Signed in! Opening Go Live panel...';waitPanel();return;}"
"else if(d.state===5){st.style.color='#f23f43';st.textContent='Error: '+d.error;}"
"else if(d.state===6){st.textContent='Cancelled on phone — click Refresh QR.';}"
"}catch(e){} setTimeout(poll,1000);}"
"async function saveManual(){const t=document.getElementById('tok').value.trim();if(!t||!document.getElementById('ack').checked)return;"
"const r=await fetch('/api/manual',{method:'POST',body:t});"
"if(r.ok){const st=document.getElementById('status');st.style.color='#23a559';st.textContent='Saved! Opening Go Live panel...';waitPanel();}}"
"poll();"
"</script></body></html>";

static void send_http(int fd, const char *status, const char *ctype, const char *body) {
    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        status, ctype, strlen(body));
    (void)send(fd, hdr, (size_t)hlen, 0);
    (void)send(fd, body, strlen(body), 0);
}

static void json_escape(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (const char *p = in; *p && o + 2 < cap; p++) {
        if (*p == '"' || *p == '\\') out[o++] = '\\';
        if ((unsigned char)*p >= 0x20) out[o++] = *p;
    }
    out[o] = '\0';
}

/* Read one request: headers plus the Content-Length body (a solved CAPTCHA
 * token can be several KB, more than one recv returns). Returns bytes read. */
static ssize_t read_request(int fd, char *buf, size_t cap) {
    size_t n = 0, want = 0;
    while (n + 1 < cap) {
        ssize_t r = recv(fd, buf + n, cap - 1 - n, 0);
        if (r <= 0) break;
        n += (size_t)r;
        buf[n] = '\0';
        const char *end = strstr(buf, "\r\n\r\n");
        if (!end) continue;
        if (!want) {
            const char *cl = strcasestr(buf, "\r\nContent-Length:");
            want = (size_t)(end + 4 - buf) + (cl && cl < end ? strtoul(cl + 17, NULL, 10) : 0);
        }
        if (n >= want) break;
    }
    buf[n] = '\0';
    return n ? (ssize_t)n : -1;
}

int setup_http_run(struct vault_creds *out_creds) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return -1;
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    int bound_port = 0;
    for (int port = SETUP_HTTP_PORT; port < SETUP_HTTP_PORT + 10; port++) {
        addr.sin_port = htons((uint16_t)port);
        if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound_port = port;
            break;
        }
    }
    if (!bound_port || listen(srv, 4) != 0) {
        close(srv);
        return -1;
    }

    char ip[64];
    get_lan_ip(ip, sizeof(ip));
    remote_auth_start();
    ps5_notify("Discord NG %s: Open http://%s:%d to sign in", DNG_VERSION, ip, bound_port);
    fprintf(stderr, "[discord-ng] setup server listening on http://%s:%d\n", ip, bound_port);

    int done = 0, saved = 0, grace_ticks = 0;
    while (!done) {
        /* Check if QR auth completed asynchronously */
        if (!saved) {
            struct ra_snapshot snap;
            remote_auth_get_status(&snap);
            if (snap.state == RA_SUCCESS) {
                vault_zero(out_creds);
                out_creds->raw_mode = 1;
                if (remote_auth_take_result(out_creds->token, sizeof(out_creds->token),
                                            out_creds->username, sizeof(out_creds->username)) == 0) {
                    vault_save(out_creds);
                    saved = 1;
                }
            }
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
        if (select(srv + 1, &rfds, NULL, NULL, &tv) <= 0) {
            /* Give the browser up to ~2.1s to receive state=4 on its next 1s poll */
            if (saved && ++grace_ticks >= 7) done = 1;
            continue;
        }

        int cli = accept(srv, NULL, NULL);
        if (cli < 0) continue;
        struct timeval ctv = { .tv_sec = 3, .tv_usec = 0 };
        setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));

        static char req[24576];
        if (read_request(cli, req, sizeof(req)) <= 0) { close(cli); continue; }

        if (strncmp(req, "GET / ", 6) == 0 || strncmp(req, "GET /index.html", 15) == 0) {
            send_http(cli, "200 OK", "text/html; charset=utf-8", SETUP_HTML);
        } else if (strncmp(req, "POST /api/qr/start", 18) == 0) {
            remote_auth_start();
            send_http(cli, "200 OK", "application/json", "{\"ok\":true}");
        } else if (strncmp(req, "GET /api/qr.svg", 15) == 0) {
            struct ra_snapshot s;
            remote_auth_get_status(&s);
            char *svg = malloc(16384);
            if (svg && s.qr_url[0] && qr_render_svg(s.qr_url, svg, 16384) > 0) {
                send_http(cli, "200 OK", "image/svg+xml", svg);
            } else {
                send_http(cli, "404 Not Found", "text/plain", "no qr");
            }
            free(svg);
        } else if (strncmp(req, "GET /api/qr/status", 18) == 0) {
            struct ra_snapshot s;
            remote_auth_get_status(&s);
            char u_esc[128], q_esc[320], e_esc[192], resp[1024];
            json_escape(s.username, u_esc, sizeof(u_esc));
            json_escape(s.qr_url, q_esc, sizeof(q_esc));
            json_escape(s.error, e_esc, sizeof(e_esc));
            snprintf(resp, sizeof(resp),
                "{\"state\":%d,\"qr_url\":\"%s\",\"username\":\"%s\",\"error\":\"%s\"}",
                (int)s.state, q_esc, u_esc, e_esc);
            send_http(cli, "200 OK", "application/json", resp);
            if (saved && s.state == RA_SUCCESS) done = 1;
        } else if (strncmp(req, "GET /api/qr/captcha", 19) == 0) {
            static char sitekey[64], rqdata[8192], sk_esc[128], rq_esc[16384], resp[16640];
            if (remote_auth_get_captcha(sitekey, sizeof(sitekey), rqdata, sizeof(rqdata)) == 0) {
                json_escape(sitekey, sk_esc, sizeof(sk_esc));
                json_escape(rqdata, rq_esc, sizeof(rq_esc));
                snprintf(resp, sizeof(resp), "{\"sitekey\":\"%s\",\"rqdata\":\"%s\"}", sk_esc, rq_esc);
                send_http(cli, "200 OK", "application/json", resp);
            } else {
                send_http(cli, "404 Not Found", "application/json", "{\"error\":\"no captcha pending\"}");
            }
        } else if (strncmp(req, "POST /api/qr/captcha", 20) == 0) {
            char *body = strstr(req, "\r\n\r\n");
            if (body) {
                body += 4;
                size_t len = strlen(body);
                while (len > 0 && (body[len - 1] == '\r' || body[len - 1] == '\n' || body[len - 1] == ' ')) len--;
                body[len] = '\0';
            }
            if (body && remote_auth_submit_captcha(body) == 0) {
                send_http(cli, "200 OK", "application/json", "{\"ok\":true}");
            } else {
                send_http(cli, "400 Bad Request", "application/json", "{\"error\":\"no captcha pending or bad token\"}");
            }
        } else if (strncmp(req, "POST /api/manual", 16) == 0) {
            const char *body = strstr(req, "\r\n\r\n");
            if (body) {
                body += 4;
                char tok[256] = {0};
                size_t len = strlen(body);
                while (len > 0 && (body[len - 1] == '\r' || body[len - 1] == '\n' || body[len - 1] == ' ')) len--;
                if (len > 10 && len < sizeof(tok)) {
                    memcpy(tok, body, len);
                    tok[len] = '\0';
                    vault_zero(out_creds);
                    out_creds->raw_mode = 1;
                    if (strncasecmp(tok, "Bearer ", 7) == 0) {
                        out_creds->raw_mode = 0;
                        snprintf(out_creds->token, sizeof(out_creds->token), "%s", tok + 7);
                    } else {
                        snprintf(out_creds->token, sizeof(out_creds->token), "%s", tok);
                    }
                    snprintf(out_creds->username, sizeof(out_creds->username), "manual");
                    vault_save(out_creds);
                    done = 1;
                    send_http(cli, "200 OK", "application/json", "{\"ok\":true}");
                } else {
                    send_http(cli, "400 Bad Request", "application/json", "{\"error\":\"invalid token\"}");
                }
            } else {
                send_http(cli, "400 Bad Request", "application/json", "{\"error\":\"no body\"}");
            }
        } else {
            send_http(cli, "404 Not Found", "text/plain", "Not Found");
        }
        close(cli);
    }

    remote_auth_stop();
    close(srv);
    ps5_notify("Discord NG: Signed in%s%s!",
               out_creds->username[0] ? " as " : "", out_creds->username);
    return 0;
}
