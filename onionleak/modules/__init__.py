"""Scan modules. Each exposes `run(ctx) -> list[Finding]` and can run on its own."""
from . import content, files, headers, status, tracking

MODULES = {
    "status": status.run,
    "headers": headers.run,
    "tracking": tracking.run,
    "files": files.run,
    "content": content.run,
}
DESCRIPTIONS = {
    "status": "Apache/Nginx status pages; extracts and classifies leaked IPs and hostnames",
    "headers": "Server, X-Powered-By, Via banners and default error pages",
    "tracking": "Analytics/ad/chat IDs that link a service to a clearnet account",
    "files": ".git, .env, backups, robots.txt, .DS_Store, directory listings",
    "content": "Emails, PGP keys, image EXIF (GPS) and cryptocurrency addresses",
    "correlate": "Cross-service operator clustering (always runs when 2+ targets are scanned)",
}
