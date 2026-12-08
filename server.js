import dns from "node:dns";

dns.setServers(["8.8.8.8", "8.8.4.4"]);
import dotenv from "dotenv";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";
dotenv.config({ path: fileURLToPath(new URL(".env", import.meta.url)) }); // works even if started from another folder
import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import helmet from "helmet";
import compression from "compression";
import hpp from "hpp";
import mongoSanitize from "express-mongo-sanitize";
import routes from "./routes.js";
import { User, Service } from "./models.js";

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) { console.error("Set JWT_SECRET (32+ characters) in .env"); process.exit(1); }
if (!process.env.MONGO_URI) { console.error("Set MONGO_URI in .env"); process.exit(1); }

const T = (...a) => a.map(([name, price]) => ({ name, price }));
const DEFAULTS = [
  { name: "Plumber", icon: "🚰", desc: "Leaks, taps, pipes, tanks, blockages", tasks: T(["Tap repair or replacement", 249], ["Leaking pipe fix", 349], ["Drain or sink blockage", 399], ["Water tank cleaning", 799]) },
  { name: "Electrician", icon: "💡", desc: "Wiring, fans, switches, inverters", tasks: T(["Fan repair or installation", 199], ["Switch or socket replacement", 149], ["MCB or fuse fix", 249], ["Full-room rewiring", 1499]) },
  { name: "AC and fridge mechanic", icon: "❄️", desc: "Servicing, gas refill, repair", tasks: T(["AC service (split)", 499], ["AC gas refill", 1899], ["AC installation", 1199], ["Fridge not cooling", 449]) },
  { name: "Car mechanic", icon: "🚗", desc: "Doorstep service and repair", tasks: T(["Basic car service", 1499], ["Battery check or jump-start", 299], ["Brake pad replacement", 999], ["Breakdown diagnosis", 349]) },
  { name: "Bike mechanic", icon: "🏍️", desc: "Service, puncture, repair at home", tasks: T(["Bike general service", 399], ["Puncture repair", 99], ["Chain and sprocket", 449], ["Brake adjustment", 149]) },
  { name: "Welder", icon: "🔥", desc: "Gates, grills, railings, fabrication", tasks: T(["Gate or grill repair", 499], ["Window grill fitting", 799], ["Small on-site weld job", 349]) },
  { name: "Construction and masonry", icon: "🧱", desc: "Repairs, plaster, tiles, paint", tasks: T(["Wall crack repair", 599], ["Tile fixing (per sq ft)", 65], ["Waterproofing (per sq ft)", 35]) },
  { name: "Labour", icon: "👷", desc: "Helpers for shifting, loading, cleaning", tasks: T(["Labourer, half day (4 hrs)", 399], ["Labourer, full day (8 hrs)", 699], ["Shifting helper team (3 people)", 1499]) },
];

const app = express();
app.set("trust proxy", 1); // correct client IPs for rate limiting behind Render, Railway, Nginx
app.disable("x-powered-by");
const origins = [process.env.CLIENT_URL, process.env.ADMIN_URL, process.env.CAPTAIN_URL].join(",").split(",").map((x) => x.trim()).filter(Boolean);
app.use(helmet({ contentSecurityPolicy: { directives: {
  defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
  fontSrc: ["'self'", "https://fonts.gstatic.com"], imgSrc: ["'self'", "data:", "https://res.cloudinary.com"],
  connectSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"], baseUri: ["'self'"], formAction: ["'self'"],
} } }));
app.use(compression());
app.use(cors({ origin: (o, cb) => cb(null, !o || origins.includes(o)), methods: ["GET", "POST", "PUT", "PATCH", "DELETE"] }));
app.use(express.json({ limit: "20kb" }));
app.use(mongoSanitize()); // strips $ and . operators from input (NoSQL injection)
app.use(hpp());
app.get("/api/health", (_q, res) => res.json({ ok: true, db: mongoose.connection.readyState === 1 }));
app.get("/sitemap.xml", async (_q, res) => {
  const site = origins[0].replace(/\/$/, "");
  const pages = ["", "/about", "/contact", "/join", "/privacy-policy", "/terms-and-conditions"];
  const svcs = (await Service.find({ active: true }).select("slug")).map((s) => `/services/${s.slug}`);
  const xml = [...pages, ...svcs].map((p) => `<url><loc>${site}${p}</loc></url>`).join("");
  res.type("application/xml").send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${xml}</urlset>`);
});
app.get("/robots.txt", (_q, res) => res.type("text/plain").send(`User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /captain/\nDisallow: /api/\nSitemap: ${origins[0].replace(/\/$/, "")}/sitemap.xml\n`));
app.use("/api", routes);
app.use("/api", (_q, res) => res.status(404).json({ message: "Not found." }));

// One server, three websites: customer at "/", admin at "/admin", captain at "/captain" (after "npm run build")
const here = path.dirname(fileURLToPath(import.meta.url));
app.use(["/admin", "/captain"], (_q, res, next) => { res.set("X-Robots-Tag", "noindex, nofollow"); next(); });
for (const [mount, dir] of [["/admin", "../admin/dist"], ["/captain", "../captain/dist"], ["", "../client/dist"]]) {
  const p = path.join(here, dir);
  if (!fs.existsSync(p)) continue;
  app.use(mount || "/", express.static(p, { index: false, maxAge: "1h" }));
  app.get(mount + "/*", (req, res, next) => (mount === "" && req.path.startsWith("/api") ? next() : res.sendFile(path.join(p, "index.html"))));
  if (mount) app.get(mount, (_q, res) => res.sendFile(path.join(p, "index.html")));
}
if (!fs.existsSync(path.join(here, "../client/dist"))) app.get("/", (_q, res) => res.send("Kaamify API is running. Run the websites with npm run dev, or build them with npm run build."));
app.use((err, _req, res, _next) => {
  if (err.code === "LIMIT_FILE_SIZE") return res.status(413).json({ message: "Image must be under 5 MB." });
  if (err.code === 11000) return res.status(409).json({ message: "A service with this name already exists." });
  if (err.type === "entity.parse.failed") return res.status(400).json({ message: "Bad request." });
  console.error(err);
  res.status(500).json({ message: "Server error. Please try again." }); // never leak internals
});

try {
  await mongoose.connect(process.env.MONGO_URI, { serverSelectionTimeoutMS: 10000 });
} catch (e) {
  console.error("\nCould not connect to MongoDB: " + e.message);
  console.error("Check these, in order:");
  console.error("  1. MongoDB Atlas > Network Access: add your current IP address (or 0.0.0.0/0 while testing).");
  console.error("  2. MONGO_URI user and password are correct. Special characters in the password must be URL-encoded (@ becomes %40).");
  console.error("  3. Your internet works. For a local MongoDB, make sure the MongoDB service is running.\n");
  process.exit(1);
}
console.log("MongoDB connected");
if (process.env.ADMIN_PHONE && process.env.ADMIN_PASSWORD) {
  // .env is the source of truth for the admin account: create it, promote it, or update its password
  let a = await User.findOne({ phone: process.env.ADMIN_PHONE });
  if (!a) { await User.create({ name: "Admin", phone: process.env.ADMIN_PHONE, password: await bcrypt.hash(process.env.ADMIN_PASSWORD, 12), role: "admin" }); console.log("Admin user created"); }
  else {
    let changed = false;
    if (a.role !== "admin") { a.role = "admin"; changed = true; }
    if (!(await bcrypt.compare(process.env.ADMIN_PASSWORD, a.password))) { a.password = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12); changed = true; }
    if (changed) { await a.save(); console.log("Admin user updated from .env"); }
  }
} else console.warn("ADMIN_PHONE / ADMIN_PASSWORD not set in .env, so no admin login exists yet.");
for (const s of await Service.find({ slug: { $exists: false } })) await s.save(); // add slugs to older records
if ((await Service.countDocuments()) === 0) { await Service.insertMany(DEFAULTS); console.log("Default services added"); }
const port = process.env.PORT || 5000;
app.listen(port, () => console.log("API ready: http://localhost:" + port + "/api/health"))
  .on("error", (e) => { console.error(e.code === "EADDRINUSE" ? `Port ${port} is already in use. Change PORT in server/.env (and the proxy in client and admin vite.config.js).` : e.message); process.exit(1); });
