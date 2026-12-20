local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"

description = [[
Detects an exposed .git repository on a web server and extracts what it leaks: the remote URL
(credentials masked), developer names and developer e-mail addresses from /.git/config and
/.git/logs/HEAD. Mirrors the `files` module of OnionLeak (same paths, same validation: the
response must really be a git file, so servers that answer 200 to everything are not reported).

Run it through Tor with proxychains (proxy_dns enabled so .onion names resolve inside Tor):
  proxychains4 nmap -sT -Pn -p 80 --script onion-git-exposure <v3-address>.onion
]]

---
-- @usage
-- proxychains4 nmap -sT -Pn -p 80 --script onion-git-exposure abcd...xyz.onion
--
-- @output
-- | onion-git-exposure:
-- |   [CRITICAL] files.git /.git/HEAD -> ref: refs/heads/main
-- |   [INFO] git.email dana.whitfield@northwind-demo.net
-- |_  [INFO] git.remote https://git.northwind-demo.net/courier/site.git

author = "OnionLeak project, CY-443"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.http

action = function(host, port)
  local opts = {no_cache = true, redirect_ok = false,
    header = {["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"}}

  local head = http.get(host, port, "/.git/HEAD", opts)
  if not (head and head.status == 200 and head.body and head.body:match("^ref:%s*refs/")) then
    return nil
  end
  local out = {("[CRITICAL] files.git /.git/HEAD -> %s"):format((head.body:gsub("%s+$", "")))}

  local emails, names, seen = {}, {}, {}
  local function add(list, value, key)
    if value and value ~= "" and not seen[key .. value] then
      seen[key .. value] = true
      list[#list + 1] = value
    end
  end

  local cfg = http.get(host, port, "/.git/config", opts)
  if cfg and cfg.status == 200 and cfg.body and cfg.body:find("[core]", 1, true) then
    out[#out + 1] = "[INFO] git.config readable"
    for url in ("\n" .. cfg.body):gmatch("\n%s*url%s*=%s*(%S+)") do
      url = url:gsub("//[^/@]+:[^/@]+@", "//***:***@")
      out[#out + 1] = "[INFO] git.remote " .. url
    end
    for e in ("\n" .. cfg.body):gmatch("\n%s*email%s*=%s*(%S+)") do add(emails, e, "e") end
    for n in ("\n" .. cfg.body):gmatch("\n%s*name%s*=%s*([^\n]+)") do add(names, (n:gsub("%s+$", "")), "n") end
  end

  local log = http.get(host, port, "/.git/logs/HEAD", opts)
  if log and log.status == 200 and log.body and log.body:find("<", 1, true) then
    out[#out + 1] = "[INFO] git.logs readable (commit history)"
    for name, e in log.body:gmatch("%x+%s+%x+%s+([^<\n]-)%s*<([^>]+@[^>]+)>") do
      add(emails, e, "e")
      add(names, name, "n")
    end
  end
  for _, e in ipairs(emails) do out[#out + 1] = "[INFO] git.email " .. e end
  for _, n in ipairs(names) do out[#out + 1] = "[INFO] git.name " .. n end
  return stdnse.format_output(true, out)
end
