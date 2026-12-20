local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"
local rand = require "rand"

description = [[
Finds Apache (mod_status / mod_info) and Nginx (stub_status) server-status pages and extracts the
IP addresses and hostnames they leak. Mirrors the `status` module of OnionLeak (same paths, same
page signatures, same classification), including its false-positive filtering:

  * private / loopback addresses are INFO (they do not reveal a public location)
  * placeholder virtual hosts (site1.com, localhost, *.local, ...) are LOW and flagged "likely internal"
  * public IPs (RFC 5737 documentation ranges count as public stand-ins) are HIGH
  * other hostnames are MEDIUM and must be validated manually; they are never probed

Run it through Tor with proxychains (proxy_dns enabled so .onion names resolve inside Tor):
  proxychains4 nmap -sT -Pn -p 80 --script onion-status-leak <v3-address>.onion
]]

---
-- @usage
-- proxychains4 nmap -sT -Pn -p 80 --script onion-status-leak abcd...xyz.onion
--
-- @output
-- PORT   STATE SERVICE
-- 80/tcp open  http
-- | onion-status-leak:
-- |   [LOW] status.page /server-status (Apache)
-- |   [HIGH] status.public_ip 203.0.113.10 (/server-status)
-- |   [MEDIUM] status.domain portal.northwind-demo.net (/server-status) not probed, validate manually
-- |_  [LOW] status.vhost site1.com (/server-status) likely internal, needs manual validation

author = "OnionLeak project, CY-443"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.http

local PATHS = {
  {"/server-status", "apache"}, {"/server-info", "apache"},
  {"/nginx-status", "nginx"}, {"/nginx_status", "nginx"}, {"/stub_status", "nginx"},
}

local NOT_A_TLD = {}
for w in ([[html htm php c h js css png jpg jpeg gif ico svg txt conf so json xml py asp aspx cgi pl
  zip log md cfg ini map woff woff2 ttf pdf gz tar sql lua go rb sh yml yaml exe dll bak old tmp lock
  env git onion pem crt key]]):gmatch("%S+") do NOT_A_TLD[w] = true end

local SOFTWARE = {}
for w in ([[apache.org nginx.org nginx.com php.net w3.org mozilla.org openssl.org ubuntu.com
  debian.org github.com google.com googletagmanager.com google-analytics.com googlesyndication.com]]):gmatch("%S+") do
  SOFTWARE[w] = true
end

local VHOST_WORDS = {site=1, host=1, vhost=1, web=1, server=1, test=1, dev=1, demo=1, staging=1, stage=1, ["local"]=1}
local VHOST_TLDS = {["local"]=1, localdomain=1, internal=1, lan=1, intranet=1, home=1, corp=1, test=1,
  invalid=1, example=1}

local function is_status_page(kind, body)
  if kind == "apache" then
    return body:find("Apache Server Status for", 1, true) or body:find("Apache Server Information", 1, true)
      or body:find("Server Version: Apache", 1, true) or body:find("<title>Apache Status", 1, true)
  end
  return body:match("Active connections:%s*%d+") and body:find("server accepts handled requests", 1, true)
end

-- 'public' for anything that is not private / loopback / link-local / reserved
-- (documentation ranges RFC 5737 are deliberately public, as in the Python module)
local function classify_ip(a, b, c, d)
  if (a == 203 and b == 0 and c == 113) or (a == 198 and b == 51 and c == 100)
     or (a == 192 and b == 0 and c == 2) then return "public" end
  if a == 10 or a == 127 or a == 0 or (a == 169 and b == 254) or (a == 192 and b == 168)
     or (a == 172 and b >= 16 and b <= 31) or (a == 100 and b >= 64 and b <= 127) or a >= 224 then
    return "private"
  end
  return "public"
end

local function classify_host(h)
  if h == "localhost" or h:match("%.localhost$") then return "vhost" end
  local base = h:gsub("^www%.", "")
  local word = base:match("^(%a+)%d*%.%a+$")
  if word and VHOST_WORDS[word] then return "vhost" end
  local last = h:match("%.(%a+)$")
  if last and VHOST_TLDS[last] then return "vhost" end
  if base == "example.com" or base == "example.net" or base == "example.org" then return "vhost" end
  return "real"
end

local function extract(body, own)
  local ips, hosts, seen = {}, {}, {}
  for a, b, c, d in body:gmatch("(%d+)%.(%d+)%.(%d+)%.(%d+)") do
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    local ip = ("%d.%d.%d.%d"):format(a, b, c, d)
    if a <= 255 and b <= 255 and c <= 255 and d <= 255 and ip ~= "0.0.0.0" and not seen[ip] then
      seen[ip] = true
      ips[#ips + 1] = {ip, classify_ip(a, b, c, d)}
    end
  end
  for tok in body:gmatch("[%w%-%.]+") do
    tok = tok:gsub("%.+$", ""):gsub("^%.+", ""):lower()
    local tld = tok:match("%.(%a%a+)$")
    if tld and not NOT_A_TLD[tld] and not tok:match("^%d+%.%d+") and tok ~= own and not seen[tok]
       and not tok:find("..", 1, true) then
      local blocked = SOFTWARE[tok]
      for s in pairs(SOFTWARE) do if tok:sub(-(#s + 1)) == "." .. s then blocked = true end end
      if not blocked then
        seen[tok] = true
        hosts[#hosts + 1] = tok
      end
    end
  end
  return ips, hosts
end

action = function(host, port)
  local out = {}
  local opts = {no_cache = true, redirect_ok = false,
    header = {["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"}}

  -- soft-404 baseline: servers that answer 200 to everything must not produce hits
  local base = http.get(host, port, "/onionleak-" .. rand.random_alpha(12), opts)

  for _, p in ipairs(PATHS) do
    local path, kind = p[1], p[2]
    local r = http.get(host, port, path, opts)
    if r and r.status == 200 and r.body and is_status_page(kind, r.body)
       and not (base and base.status == 200 and base.body == r.body) then
      out[#out + 1] = ("[LOW] status.page %s (%s)"):format(path, kind == "apache" and "Apache" or "Nginx stub_status")
      local ips, hosts = extract(r.body, host.targetname or host.name or "")
      for _, e in ipairs(ips) do
        if e[2] == "public" then
          out[#out + 1] = ("[HIGH] status.public_ip %s (%s)"):format(e[1], path)
        else
          out[#out + 1] = ("[INFO] status.private_ip %s (%s)"):format(e[1], path)
        end
      end
      for _, h in ipairs(hosts) do
        if classify_host(h) == "vhost" then
          out[#out + 1] = ("[LOW] status.vhost %s (%s) likely internal, needs manual validation"):format(h, path)
        else
          out[#out + 1] = ("[MEDIUM] status.domain %s (%s) not probed, validate manually"):format(h, path)
        end
      end
    end
  end
  if #out == 0 then return nil end
  return stdnse.format_output(true, out)
end
