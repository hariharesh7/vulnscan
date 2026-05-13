import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import { fileURLToPath } from "url";
import net from "net";
import dns from "dns";
import { promisify } from "util";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const lookup = promisify(dns.lookup);

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // API Route: Vulnerability Scan
  app.post("/api/scan", async (req, res) => {
    const { target } = req.body;

    if (!target) {
      return res.status(400).json({ error: "Target is required" });
    }

    try {
      const results: any = {
        target,
        timestamp: new Date().toISOString(),
        open_ports: [],
        weak_configs: [],
        server_header: null,
        outdated_software: [],
        recommendations: [],
      };

      // 1. Host resolution
      let ip = target;
      try {
        const resolved = await lookup(target);
        ip = resolved.address;
      } catch (e) {
        // Might already be an IP or resolution failed
      }

      // 2. Port Scan (limited set for performance & safety)
      const portsToScan = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 5432, 8080];
      
      const scanPort = (port: number): Promise<boolean> => {
        return new Promise((resolve) => {
          const socket = new net.Socket();
          socket.setTimeout(1500); // 1.5s timeout
          
          socket.on("connect", () => {
            socket.destroy();
            resolve(true);
          });
          
          socket.on("timeout", () => {
            socket.destroy();
            resolve(false);
          });
          
          socket.on("error", () => {
            socket.destroy();
            resolve(false);
          });
          
          socket.connect(port, ip);
        });
      };

      // Perform scan concurrently but with a bit of control
      const portResults = await Promise.all(
        portsToScan.map(async (port) => ({
          port,
          isOpen: await scanPort(port),
        }))
      );

      results.open_ports = portResults.filter(p => p.isOpen).map(p => p.port);

      // 3. Weak Config Detection
      const weak_ports: Record<number, string> = {
        21: "FTP Port Open - May allow insecure login sessions.",
        23: "Telnet Port Open - Insecure remote access protocol detected.",
        445: "SMB Port Open - Potential entry point for ransomware or SMB vulnerabilities.",
        8080: "Alternative HTTP Port Open - Often used for unhardened management interfaces.",
        3306: "MySQL Port Open - Database exposes direct connection risk.",
        5432: "PostgreSQL Port Open - Database exposes direct connection risk.",
      };

      results.open_ports.forEach((port: number) => {
        if (weak_ports[port]) {
          results.weak_configs.push(weak_ports[port]);
        }
      });

      // 4. Web Server Header Check
      try {
        const protocol = target.startsWith("http") ? "" : "http://";
        const url = `${protocol}${target}`;
        
        // Use a 5s timeout for the fetch
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 5000);
        
        const response = await fetch(url, { 
          method: 'HEAD',
          signal: controller.signal,
          headers: {
            'User-Agent': 'Mozilla/5.0 (VulnerabilityScanner/1.0)'
          }
        }).catch(() => null);
        
        clearTimeout(timeoutId);

        if (response) {
          const server = response.headers.get("Server");
          results.server_header = server;

          if (server) {
            const outdated_patterns = [
              { pattern: "Apache/2.2", message: "Apache 2.2 is end-of-life." },
              { pattern: "PHP/5", message: "PHP 5.x is severely outdated and insecure." },
              { pattern: "nginx/1.10", message: "nginx 1.10 is an older stable version." },
              { pattern: "IIS/6.0", message: "IIS 6.0 is legacy and unsupported." }
            ];

            outdated_patterns.forEach(p => {
              if (server.includes(p.pattern)) {
                results.outdated_software.push(p.message);
              }
            });
          }
        }
      } catch (e) {
        // HTTP check failed
      }

      // 5. Recommendations
      if (results.open_ports.includes(21)) results.recommendations.push("Disable FTP and use SFTP (Port 22).");
      if (results.open_ports.includes(23)) results.recommendations.push("Disable Telnet; use SSH for all remote management.");
      if (results.open_ports.includes(445)) results.recommendations.push("Restrict SMB access to private networks or VPNs.");
      if (results.open_ports.length > 5) results.recommendations.push("Consider implementing a stricter firewall policy to minimize attack surface.");
      results.recommendations.push("Ensure all identified software is patched to the latest version.");

      res.json(results);
    } catch (error) {
      console.error("Scan Error:", error);
      res.status(500).json({ error: "Internal server error during scan" });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
