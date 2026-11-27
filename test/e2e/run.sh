#!/usr/bin/env bash
# End-to-end tests against real UniFi OS Server, authentik and Envoy in Docker.
# Usage: test/e2e/run.sh [--keep]   Needs docker, curl, jq, openssl.
set -euo pipefail
cd "$(dirname "$0")"
KEEP=${1:-}
W=$PWD/work
C="docker compose"
rm -rf "$W"
mkdir -p "$W/pki" "$W/sso/passwords" "$W/sso/bindings"
chmod 700 "$W"
RUN_UID=$(id -u)
RUN_GID=$(id -g)
export RUN_UID RUN_GID

PASSED=0
FAILED=0
pass() { echo "PASS  $*"; PASSED=$((PASSED + 1)); }
fail() { echo "FAIL  $*"; FAILED=$((FAILED + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
eq() { [ "$1" = "$2" ] || { echo "      expected [$2], got [$1]" >&2; return 1; }; }
has() { case "$1" in *"$2"*) return 0 ;; esac; echo "      [$2] not found" >&2; return 1; }
step() { echo; echo "== $*"; }

finish() {
	local rc=$?
	if [ "$rc" -ne 0 ] || [ "$FAILED" -gt 0 ]; then
		# phantasma never logs secrets. Other services log sign-in codes, so only their warnings.
		step "service logs"
		$C --profile sso ps -a 2>/dev/null || true
		docker stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}' 2>/dev/null || true
		curl -s -o /dev/null -w 'authentik health: %{http_code}\n' "http://127.0.0.1:9000/-/health/ready/" || true
		for svc in $($C ps -a --status exited --format '{{.Service}}' 2>/dev/null); do
			echo "-- last lines of exited service $svc"
			$C logs --no-color --tail 25 "$svc" 2>/dev/null | grep -viE 'code=|state=|token|password|secret' || true
		done
		$C --profile sso logs --no-color --tail 100 phantasma 2>/dev/null || true
		$C logs --no-color envoy authentik authentik-worker postgresql 2>/dev/null |
			grep -iE '"level": ?"(warning|error|critical)"|\]\[(warning|error|critical)\]|error|fatal|exception' |
			grep -viE 'code=|state=|token' | tail -60 || true
	fi
	if [ "$KEEP" != --keep ]; then
		$C --profile sso down -v --remove-orphans >/dev/null 2>&1 || true
		rm -rf "$W"
	fi
	echo
	echo "passed: $PASSED  failed: $FAILED"
	if [ "$rc" -ne 0 ] || [ "$FAILED" -gt 0 ]; then exit 1; fi
}
trap finish EXIT

waitfor() { # description, seconds, command...
	local what=$1 limit=$2 i=0
	shift 2
	until "$@" >/dev/null 2>&1; do
		i=$((i + 5))
		[ "$i" -ge "$limit" ] && { echo "timed out after ${limit}s waiting for $what"; return 1; }
		sleep 5
	done
}

# Throwaway secrets, masked in GitHub Actions logs. Not run in a subshell,
# so the mask command reaches the runner instead of the variable.
newsecret() { # variable-name [suffix]
	local v
	v="$(openssl rand -hex 32)${2:-}"
	if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::add-mask::$v"; fi
	printf -v "$1" %s "$v"
}
newsecret PG_PASS
newsecret AK_SECRET_KEY
newsecret AK_BOOTSTRAP_PASSWORD
newsecret AK_BOOTSTRAP_TOKEN
export PG_PASS AK_SECRET_KEY AK_BOOTSTRAP_PASSWORD AK_BOOTSTRAP_TOKEN
newsecret OWNER_PASS 'Aa1!'
newsecret PROV_PASS 'Bb2!'
newsecret LOCK_PASS 'Cc3!'
newsecret RATE_PASS 'Dd4!'
newsecret USER_PASS

step "test PKI"
(
	cd "$W/pki"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=e2e-root -keyout ca.key -out ca.crt 2>/dev/null
	for spec in unifi.test:serverAuth phantasma.e2e.test:serverAuth gateway.e2e.test:clientAuth rogue.e2e.test:clientAuth; do
		n=${spec%%:*}
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$n" -keyout "$n.key" -out "$n.csr" 2>/dev/null
		printf 'subjectAltName=DNS:%s\nextendedKeyUsage=%s\n' "$n" "${spec#*:}" >"$n.ext"
		openssl x509 -req -in "$n.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile "$n.ext" -out "$n.crt" 2>/dev/null
	done
	chmod 755 . && chmod 644 ./*.crt ./*.key # test-only keys, read by containers
)
echo "done"

step "start UniFi, authentik and Envoy"
$C up -d --quiet-pull unifi postgresql authentik authentik-worker envoy

U=https://127.0.0.1:11443
AK=http://127.0.0.1:9000
unifi_up() { [ "$(curl -sk -o /dev/null -w '%{http_code}' "$U/api/system")" = 200 ]; }
waitfor "UniFi OS Server" 900 unifi_up
waitfor "authentik" 600 curl -sf "$AK/-/health/ready/"
echo "ready"

# ---------------------------------------------------------------- UniFi
jq_login() { jq -n --arg u "$1" --arg p "$2" '{username:$u,password:$p}'; }
login_code() { curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$(jq_login "$1" "$2")" "$U/api/auth/login"; }
session() { # user password: writes $W/<user>.jar and .csrf
	curl -sk -c "$W/$1.jar" -o /dev/null -H 'Content-Type: application/json' -d "$(jq_login "$1" "$2")" "$U/api/auth/login"
	curl -sk -b "$W/$1.jar" -D - -o /dev/null "$U/api/users/self" | awk -F': ' 'tolower($1)=="x-csrf-token"{print $2}' | tr -d '\r' >"$W/$1.csrf"
}
oapi() { # method path [json]: users API as the owner
	curl -sk -b "$W/owner.jar" -H "X-Csrf-Token: $(cat "$W/owner.csrf")" -H 'Content-Type: application/json' -X "$1" ${3:+-d "$3"} "$U/proxy/users/api$2"
}
admins() { oapi GET "/v2/users/admin/uos?page_num=1&page_size=500"; }
role_of() { admins | jq -r --arg u "$1" '.data[] | select(.username==$u) | .roles[0].name'; }
exists() { [ -n "$(admins | jq -r --arg u "$1" '.data[] | select(.username==$u) | .unique_id')" ]; }
in_group() { # group-name username
	local gid uid
	gid=$(oapi GET /v2/user_groups | jq -r --arg g "$1" '.data[] | select(.name==$g) | .unique_id')
	uid=$(admins | jq -r --arg u "$2" '.data[] | select(.username==$u) | .unique_id')
	[ -n "$gid" ] && [ -n "$uid" ] && oapi GET "/v2/user_group/$gid/users?page_num=1&page_size=500" | jq -e --arg id "$uid" 'any(.data[]?; .unique_id==$id)' >/dev/null
}
login_ok() { [ "$(login_code "$1" "$2")" = 200 ]; }
gone() { ! exists "$1"; }
not_in_group() { ! in_group "$1" "$2"; }
username_for() { # same rule as UsernameFor in src/internal/provision
	local e lp
	e=$(printf %s "$1" | tr 'A-Z' 'a-z')
	lp=$(printf %s "${e%%@*}" | tr -cd 'a-z0-9._-' | cut -c1-40)
	echo "sso-$lp-$(printf %s "$e" | sha256sum | cut -c1-16)"
}

step "UniFi first-time setup and test accounts"
code=$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$(jq -n --arg p "$OWNER_PASS" \
	'{name:"e2e",username:"owner",password:$p,country:840,timezone:"America/New_York",updateFirmware:false}')" "$U/api/setup")
check "first-time setup works with a local owner and no UI.com account" eq "$code" 200
waitfor "owner login" 120 login_ok owner "$OWNER_PASS"
session owner "$OWNER_PASS"
oapi POST /v2/custom_role '{"name":"Network Admin","permissions":[{"manifest_unique_key":"network.management","formulas":["admin"]}]}' >/dev/null
oapi POST /v2/custom_role '{"name":"Network Viewer","permissions":[{"manifest_unique_key":"network.management","formulas":["readonly"]}]}' >/dev/null
SUPER=$(oapi GET /v2/custom_roles | jq -r '.data[] | select(.system_key=="super_administrator") | .unique_id')
NETADMIN=$(oapi GET /v2/custom_roles | jq -r '.data[] | select(.name=="Network Admin") | .unique_id')
mkuser() { oapi POST /v2/user "$(jq -n --arg u "$1" --arg p "$2" --arg r "$3" '{first_name:$u,username:$u,password:$p,only_local_account:true,role_id:$r}')" | jq -r .codeS; }
check "owner creates the provisioning Super Admin" eq "$(mkuser provisioner "$PROV_PASS" "$SUPER")" SUCCESS
mkuser lockme "$LOCK_PASS" "$NETADMIN" >/dev/null
mkuser ratelimit "$RATE_PASS" "$NETADMIN" >/dev/null

step "UniFi login API behavior"
hdr=$(curl -sk -D - -o /dev/null -H 'Content-Type: application/json' -d "$(jq -n --arg p "$OWNER_PASS" '{username:"owner",password:$p,rememberMe:true}')" "$U/api/auth/login" | tr -d '\r')
cookie=$(echo "$hdr" | grep -i '^set-cookie: TOKEN=' | tr 'A-Z' 'a-z')
cookie_flags() { has "$cookie" httponly && has "$cookie" secure && has "$cookie" samesite=none; }
check "login sets an httpOnly, secure, SameSite=None TOKEN cookie" cookie_flags
exp=$(echo "$hdr" | awk -F': ' 'tolower($1)=="x-token-expire-time"{print $2}')
now=$(($(date +%s) * 1000))
check "rememberMe gives a session of about 30 days" test $(((exp - now) / 86400000)) -ge 29
exp=$(curl -sk -D - -o /dev/null -H 'Content-Type: application/json' -d "$(jq_login owner "$OWNER_PASS")" "$U/api/auth/login" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-token-expire-time"{print $2}')
check "without rememberMe the session is about 2 hours" test $(((exp - now) / 3600000)) -le 2
code=$(curl -sk -o /dev/null -w '%{http_code}' -b "$W/owner.jar" -X PATCH -H 'Content-Type: application/json' -d '{"name":"e2e-a"}' "$U/api/system")
check "a settings change without the CSRF token is refused" eq "$code" 403
code=$(curl -sk -o /dev/null -w '%{http_code}' -b "$W/owner.jar" -H "X-Csrf-Token: $(cat "$W/owner.csrf")" -X PATCH -H 'Content-Type: application/json' -d '{"name":"e2e-b"}' "$U/api/system")
check "a settings change with the CSRF token from any GET succeeds" eq "$code" 200

step "UniFi lockout and rate limits"
codes=""
for _ in 1 2 3 4 5 6; do codes="$codes $(login_code lockme wrong-password)"; done
check "five wrong passwords return 403, the sixth 429" eq "$codes" " 403 403 403 403 403 429"
check "the locked account refuses even the right password" eq "$(login_code lockme "$LOCK_PASS")" 429
check "the lockout is per account, not per address" eq "$(login_code nobody wrong)" 403
$C exec -T unifi systemctl restart ulp-go
waitfor "ulp-go after restart" 120 login_ok lockme "$LOCK_PASS" &&
	pass "restarting UniFi's login service clears the lockout" || fail "restarting UniFi's login service clears the lockout"
codes=""
for _ in 1 2 3 4 5 6 7 8; do codes="$codes $(login_code ratelimit "$RATE_PASS")"; done
check "repeated successful logins hit the per-minute limit (429)" has "$codes" 429
sleep 62
check "the successful-login limit clears after a minute" eq "$(login_code ratelimit "$RATE_PASS")" 200

step "Go live tests: provisioning API and Super Admins"
docker run --rm --network host -v "$PWD/../..:/src" -w /src -u "$RUN_UID:$RUN_GID" \
	-e GOPATH=/tmp/go -e GOCACHE=/tmp/gocache -e HOME=/tmp -e LIVE_UNIFI_URL="$U" \
	-e LIVE_PROVISIONER_PASSWORD="$PROV_PASS" -e LIVE_OWNER_PASSWORD="$OWNER_PASS" \
	"${GO_IMAGE:-docker.io/library/golang:1.27-bookworm}" go test -tags live -run TestLive -count=1 -v ./src/internal/provision 2>&1 |
	grep -E '^(=== RUN|--- |\s+live_test|ok|FAIL|PASS)' | tee "$W/live.txt"
check "Go live tests pass" grep -q '^ok' "$W/live.txt"

# ---------------------------------------------------------------- authentik
akapi() { curl -s -H "Authorization: Bearer $AK_BOOTSTRAP_TOKEN" -H 'Content-Type: application/json' -X "$1" ${3:+-d "$3"} "$AK/api/v3$2"; }

step "authentik: groups, people, providers, applications"
declare -A GROUP
for g in unifi-superadmins unifi-admins unifi-viewers; do
	GROUP[$g]=$(akapi POST /core/groups/ "{\"name\":\"$g\"}" | jq -r .pk)
done
declare -A USERPK
mkakuser() { # name email group-or-empty
	local groups='[]'
	[ -n "$3" ] && groups="[\"${GROUP[$3]}\"]"
	USERPK[$1]=$(akapi POST /core/users/ "$(jq -n --arg u "$1" --arg e "$2" --argjson g "$groups" '{username:$u,name:$u,email:$e,groups:$g,path:"users"}')" | jq -r .pk)
	akapi POST "/core/users/${USERPK[$1]}/set_password/" "$(jq -n --arg p "$USER_PASS" '{password:$p}')" >/dev/null
}
mkakuser alice alice@e2e.test unifi-admins
mkakuser carol carol@e2e.test unifi-viewers
mkakuser boss boss@e2e.test unifi-superadmins
mkakuser bob bob@e2e.test ""
flow() { akapi GET "/flows/instances/?slug=$1" | jq -r '.results[0].pk'; }
AUTHZ=$(flow default-provider-authorization-implicit-consent)
INVAL=$(flow default-provider-invalidation-flow)
KEY=$(akapi GET "/crypto/certificatekeypairs/?has_key=true" | jq -r '.results[0].pk')
SCOPES=$(akapi GET "/propertymappings/provider/scope/?page_size=100" | jq -c '[.results[] | select(.scope_name|IN("openid","email","profile")) | .pk]')
bind() { # app-pk
	local o=0
	for g in unifi-superadmins unifi-admins unifi-viewers; do
		akapi POST /policies/bindings/ "{\"target\":\"$1\",\"group\":\"${GROUP[$g]}\",\"order\":$o}" >/dev/null
		o=$((o + 1))
	done
}
PROXY=$(akapi POST /providers/proxy/ "$(jq -n --arg a "$AUTHZ" --arg i "$INVAL" \
	'{name:"unifi",authorization_flow:$a,invalidation_flow:$i,external_host:"https://unifi.test:18443",mode:"forward_single",access_token_validity:"hours=8"}')" | jq -r .pk)
bind "$(akapi POST /core/applications/ "{\"name\":\"UniFi\",\"slug\":\"unifi\",\"provider\":$PROXY}" | jq -r .pk)"
OIDC=$(akapi POST /providers/oauth2/ "$(jq -n --arg a "$AUTHZ" --arg i "$INVAL" --arg k "$KEY" --argjson s "$SCOPES" \
	'{name:"phantasma",authorization_flow:$a,invalidation_flow:$i,client_type:"confidential",grant_types:["authorization_code"],signing_key:$k,property_mappings:$s,
	  redirect_uris:[{matching_mode:"strict",url:"https://unifi.test:18443/sso/callback"}]}')")
bind "$(akapi POST /core/applications/ "{\"name\":\"Phantasma\",\"slug\":\"phantasma\",\"provider\":$(echo "$OIDC" | jq .pk)}" | jq -r .pk)"
OUTPOST=$(akapi GET "/outposts/instances/?managed__iexact=goauthentik.io/outposts/embedded" | jq -r '.results[0].pk')
CFG=$(akapi GET "/outposts/instances/$OUTPOST/" | jq '.config | .authentik_host="http://auth.test:9000"')
akapi PATCH "/outposts/instances/$OUTPOST/" "$(jq -n --argjson c "$CFG" --argjson p "$PROXY" '{providers:[$p],config:$c}')" >/dev/null
check "the OIDC provider publishes an RS256 signing key" eq "$(curl -s "$AK/application/o/phantasma/jwks/" | jq -r '.keys[0].alg')" RS256

step "start phantasma"
umask 077
echo "$OIDC" | jq -r .client_secret >"$W/sso/client-secret"
echo "$AK_BOOTSTRAP_TOKEN" >"$W/sso/directory-token"
printf %s "$PROV_PASS" >"$W/sso/passwords/provisioner"
printf %s "$OWNER_PASS" >"$W/sso/passwords/owner"
cat >"$W/sso/roles.json" <<'JSON'
{"rules":[
  {"group":"unifi-superadmins","role":"Super Admin"},
  {"group":"unifi-admins","role":"Network Admin","unifiGroups":["Network Team"]},
  {"group":"unifi-viewers","role":"Network Viewer","unifiGroups":["Read Only"]}
]}
JSON
umask 022
SSO_CLIENT_ID=$(echo "$OIDC" | jq -r .client_id)
export SSO_CLIENT_ID
$C --profile sso up -d --build --quiet-pull phantasma
sso_up() { $C --profile sso logs phantasma 2>/dev/null | grep -q '"listening"'; }
waitfor "phantasma" 180 sso_up
echo "listening"

# ---------------------------------------------------------------- sign-in through the gateway
R=(--resolve auth.test:9000:127.0.0.1 --resolve unifi.test:18443:127.0.0.1 --cacert "$W/pki/ca.crt" -s)
G=https://unifi.test:18443
ak_signin() { # user: authentik session in $W/<user>.ak
	local f=http://auth.test:9000/api/v3/flows/executor/default-authentication-flow/
	rm -f "$W/$1.ak"
	curl "${R[@]}" -c "$W/$1.ak" -b "$W/$1.ak" "$f?query=" -o /dev/null
	curl "${R[@]}" -L -c "$W/$1.ak" -b "$W/$1.ak" -H 'Content-Type: application/json' -d "{\"component\":\"ak-stage-identification\",\"uid_field\":\"$1\"}" "$f?query=" -o /dev/null
	curl "${R[@]}" -L -c "$W/$1.ak" -b "$W/$1.ak" -H 'Content-Type: application/json' -d "$(jq -n --arg p "$USER_PASS" '{component:"ak-stage-password",password:$p}')" "$f?query=" -o /dev/null
}
sso() { # user: runs /sso/, prints "<code> <final url>"
	curl "${R[@]}" -L -c "$W/$1.ak" -b "$W/$1.ak" -o "$W/$1.page" -w '%{http_code} %{url_effective}' "$G/sso/"
}

step "the gate in front of the console"
code=$(curl "${R[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$G/")
check "an anonymous request is sent to the identity provider" has "$code" "302 http://auth.test:9000/application/o/authorize/"
code=$(curl "${R[@]}" -o /dev/null -w '%{http_code}' "$G/api/users/self")
check "the UniFi API is not reachable anonymously" eq "$code" 302
ak_signin bob
sso bob >/dev/null
check "a person in no mapped group is refused by the identity provider" grep -q "Permission denied" "$W/bob.page"
no_token() { ! grep -q $'\tTOKEN\t' "$1"; }
check "and gets no UniFi session" no_token "$W/bob.ak"

step "single sign-on and provisioning"
ALICE=$(username_for alice@e2e.test)
CAROL=$(username_for carol@e2e.test)
BOSS=$(username_for boss@e2e.test)
ak_signin alice
check "a member signs in through /sso/ and lands on the console" eq "$(sso alice)" "200 $G/"
check "the browser holds a UniFi TOKEN cookie" grep -q $'\tTOKEN\t' "$W/alice.ak"
check "UniFi sees the person's own managed account" eq "$(curl "${R[@]}" -b "$W/alice.ak" "$G/api/users/self" | jq -r .username)" "$ALICE"
check "the account has the mapped role" eq "$(role_of "$ALICE")" "Network Admin"
check "and is in the mapped UniFi group, created on demand" in_group "Network Team" "$ALICE"
gw_patch() { # user: PATCH a console setting through the gateway with the CSRF token from a GET
	local csrf
	csrf=$(curl "${R[@]}" -b "$W/$1.ak" -D - -o /dev/null "$G/api/users/self" | awk -F': ' 'tolower($1)=="x-csrf-token"{print $2}' | tr -d '\r')
	curl "${R[@]}" -b "$W/$1.ak" -H "X-Csrf-Token: $csrf" -X PATCH -H 'Content-Type: application/json' -d '{"name":"e2e-sso"}' -o /dev/null -w '%{http_code}' "$G/api/system"
}
check "the mapped role is enforced: a Network Admin cannot change console settings" eq "$(gw_patch alice)" 403
code=$(curl "${R[@]}" -b "$W/alice.ak" -o /dev/null -m 5 -w '%{http_code}' -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
	-H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H "Origin: $G" "$G/api/ws/system" || true)
check "the WebSocket upgrades through the gateway" eq "$code" 101
code=$(curl "${R[@]}" -b "$W/alice.ak" -o /dev/null -w '%{http_code} %{redirect_url}' "$G/login")
check "/login sends people back to /sso/" eq "$code" "302 $G/sso/"
sso alice >/dev/null
check "signing in again does not create a second account" eq "$(admins | jq --arg u "$ALICE" '[.data[] | select(.username==$u)] | length')" 1

ak_signin carol
sso carol >/dev/null
check "another group maps to another role" eq "$(role_of "$CAROL")" "Network Viewer"
check "and to its own UniFi group" in_group "Read Only" "$CAROL"
ak_signin boss
sso boss >/dev/null
check "the account is a Super Admin" eq "$(role_of "$BOSS")" "Super Admin"
check "a Super Admin changes console settings through the gateway after SSO" eq "$(gw_patch boss)" 200

rm "$W/sso/passwords/$ALICE"
check "a lost password is reset at the next sign-in" eq "$(sso alice)" "200 $G/"
check "and stored again" test -s "$W/sso/passwords/$ALICE"
check "the binding is kept apart from the passwords" test -s "$W/sso/bindings/$ALICE"

step "mutual TLS to phantasma"
direct() { curl -s --cacert "$W/pki/ca.crt" --resolve phantasma.e2e.test:28443:127.0.0.1 "$@" -o /dev/null -w '%{http_code}' https://phantasma.e2e.test:28443/sso/ || true; }
check "no client certificate is refused" eq "$(direct)" 000
check "a certificate from the same CA with another name is refused" eq "$(direct --cert "$W/pki/rogue.e2e.test.crt" --key "$W/pki/rogue.e2e.test.key")" 000
check "the gateway's certificate is accepted" eq "$(direct --cert "$W/pki/gateway.e2e.test.crt" --key "$W/pki/gateway.e2e.test.key")" 302

step "cleanup follows the identity provider"
akapi PATCH "/core/users/${USERPK[alice]}/" '{"groups":[]}' >/dev/null
akapi PATCH "/core/users/${USERPK[carol]}/" "{\"groups\":[\"${GROUP[unifi-admins]}\"]}" >/dev/null
akapi PATCH "/core/users/${USERPK[boss]}/" '{"groups":[]}' >/dev/null
waitfor "reconcile" 200 gone "$ALICE" &&
	pass "a person who left loses their UniFi account" || fail "a person who left loses their UniFi account"
check "and their stored password" test ! -e "$W/sso/passwords/$ALICE"
check "and their binding" test ! -e "$W/sso/bindings/$ALICE"
check "a person moved to another group gets that group's role" eq "$(role_of "$CAROL")" "Network Admin"
check "joins the new UniFi group" in_group "Network Team" "$CAROL"
check "and leaves the old one" not_in_group "Read Only" "$CAROL"
check "a departed Super Admin is removed with the owner credential" gone "$BOSS"
for keep in owner provisioner lockme ratelimit; do
	check "$keep is never touched" exists "$keep"
done
