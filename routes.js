import { Router } from "express";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import multer from "multer";
import mongoose from "mongoose";
import { randomInt } from "node:crypto";
import rateLimit from "express-rate-limit";
import { v2 as cloudinary } from "cloudinary";
import { User, Service, Booking, Message, Setting, STATUS } from "./models.js";

cloudinary.config({ cloud_name: process.env.CLOUDINARY_CLOUD_NAME, api_key: process.env.CLOUDINARY_API_KEY, api_secret: process.env.CLOUDINARY_API_SECRET });
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 1 }, fileFilter: (_q, f, cb) => cb(null, ["image/jpeg", "image/png", "image/webp"].includes(f.mimetype)) });
const limiter = (max, mins) => rateLimit({ windowMs: mins * 60 * 1000, limit: max, standardHeaders: true, legacyHeaders: false, message: { message: "Too many attempts. Please try again later." } });
const authLimit = limiter(10, 15), bookLimit = limiter(20, 60), contactLimit = limiter(5, 60), actLimit = limiter(200, 15);

const r = Router();
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const fail = (res, code, message) => res.status(code).json({ message });
const str = (v, max = 200) => String(v ?? "").trim().slice(0, max); // always a plain string, never an object
const ids = (a) => (Array.isArray(a) ? a.filter((x) => mongoose.isValidObjectId(x)) : []);
const sign = (u, exp) => jwt.sign({ id: u._id, role: u.role }, process.env.JWT_SECRET, { expiresIn: exp, algorithm: "HS256" });
const pub = (u) => ({ id: u._id, name: u.name, phone: u.phone, role: u.role });
const PHONE = /^[6-9]\d{9}$/;
const OPEN = ["Assigned", "Accepted", "On the way", "In progress"];
const setStatus = (b, s) => { b.status = s; b.history.push({ status: s }); };

r.param("id", (_q, res, next, id) => (mongoose.isValidObjectId(id) ? next() : fail(res, 400, "Invalid id.")));

// Every request re-checks the user in the database, so blocking someone takes effect immediately.
const auth = wrap(async (req, res, next) => {
  let p;
  try { p = jwt.verify((req.headers.authorization || "").replace("Bearer ", ""), process.env.JWT_SECRET, { algorithms: ["HS256"] }); }
  catch { return fail(res, 401, "Please log in to continue."); }
  const u = await User.findById(p.id).select("role blocked name phone");
  if (!u || u.blocked) return fail(res, 401, "Your session has ended. Please log in again.");
  req.user = { id: String(u._id), role: u.role, name: u.name, phone: u.phone };
  next();
});
const only = (role) => (req, res, next) => (req.user.role === role ? next() : fail(res, 403, "Not allowed."));
const admin = only("admin"), captain = only("captain");

const uploadImg = (buf) => new Promise((ok, no) =>
  cloudinary.uploader.upload_stream({ folder: "kaamify/services", transformation: [{ width: 1200, crop: "limit", quality: "auto", fetch_format: "auto" }] }, (e, x) => (e ? no(e) : ok(x))).end(buf));

// ---------- Auth (customer, admin and captain log in through separate endpoints) ----------
r.post("/auth/register", authLimit, wrap(async (req, res) => {
  const name = str(req.body.name, 60), phone = str(req.body.phone, 10), password = str(req.body.password, 100);
  if (name.length < 2) return fail(res, 400, "Enter your name.");
  if (!PHONE.test(phone)) return fail(res, 400, "Enter a valid 10-digit mobile number.");
  if (password.length < 8) return fail(res, 400, "Password must be at least 8 characters.");
  if (await User.findOne({ phone })) return fail(res, 409, "This number is already registered. Please log in.");
  const u = await User.create({ name, phone, password: await bcrypt.hash(password, 12) });
  res.json({ token: sign(u, "7d"), user: pub(u) });
}));
const loginAs = (role, exp) => wrap(async (req, res) => {
  const u = await User.findOne({ phone: str(req.body.phone, 10) });
  const ok = u && (await bcrypt.compare(str(req.body.password, 100), u.password));
  if (!ok || u.role !== role) return fail(res, 401, "Wrong mobile number or password.");
  if (u.blocked) return fail(res, 403, "This account is disabled. Please contact support.");
  res.json({ token: sign(u, exp), user: pub(u) });
});
r.post("/auth/login", authLimit, loginAs("customer", "7d"));
r.post("/auth/admin-login", authLimit, loginAs("admin", "4h"));
r.post("/auth/captain-login", authLimit, loginAs("captain", "12h"));
r.get("/auth/me", auth, (req, res) => res.json({ user: { id: req.user.id, name: req.user.name, phone: req.user.phone, role: req.user.role } }));

// ---------- Website settings (admin edits, everyone reads) ----------
const FAQS = [
  { q: "How is the final price decided?", a: "Standard jobs use the listed price. If the captain finds something extra, they tell you the cost and start only after you agree." },
  { q: "When do I pay?", a: "After the work is done, by cash or UPI directly to the captain." },
  { q: "Can I cancel a booking?", a: "Yes, free of charge until the captain starts the work. Use My bookings." },
  { q: "What if the problem comes back?", a: "Every job has a 30-day warranty on workmanship. Contact us and we send someone free of charge." },
];
const settings = async () => (await Setting.findOne()) || (await Setting.create({ faqs: FAQS }));
r.get("/settings", wrap(async (_q, res) => res.json(await settings())));
r.put("/settings", auth, admin, wrap(async (req, res) => {
  const s = await settings(), b = req.body;
  Object.assign(s, {
    siteName: str(b.siteName, 40) || "Kaamify", phone: str(b.phone, 20), whatsapp: str(b.whatsapp, 15), email: str(b.email, 100), address: str(b.address, 200),
    heroTitle: str(b.heroTitle, 90), heroSub: str(b.heroSub, 220), banner: str(b.banner, 160), bannerOn: b.bannerOn === true,
    visitCharge: Math.min(10000, Math.max(0, Number(b.visitCharge) || 0)),
    faqs: (Array.isArray(b.faqs) ? b.faqs : []).slice(0, 20).map((f) => ({ q: str(f.q, 150), a: str(f.a, 500) })).filter((f) => f.q && f.a),
  });
  res.json(await s.save());
}));

// ---------- Services ----------
r.get("/services", wrap(async (_q, res) => res.json(await Service.find({ active: true }).sort("createdAt"))));
r.get("/services/all", auth, admin, wrap(async (_q, res) => res.json(await Service.find().sort("createdAt"))));
r.get("/services/slug/:slug", wrap(async (req, res) => {
  const s = await Service.findOne({ slug: str(req.params.slug, 80), active: true });
  s ? res.json(s) : fail(res, 404, "Service not found.");
}));
const readService = (b) => {
  let tasks = [];
  try { tasks = JSON.parse(b.tasks || "[]").slice(0, 40).map((t) => ({ name: str(t.name, 100), price: Number(t.price) })).filter((t) => t.name && t.price >= 0 && t.price < 1e7); } catch {}
  return { name: str(b.name, 80), icon: str(b.icon, 8) || "🛠️", desc: str(b.desc, 300), tasks, active: b.active !== "false" };
};
r.post("/services", auth, admin, upload.single("image"), wrap(async (req, res) => {
  const data = readService(req.body);
  if (!data.name) return fail(res, 400, "Service name is required.");
  if (req.file) { const x = await uploadImg(req.file.buffer); data.image = { url: x.secure_url, publicId: x.public_id }; }
  res.status(201).json(await Service.create(data));
}));
r.put("/services/:id", auth, admin, upload.single("image"), wrap(async (req, res) => {
  const s = await Service.findById(req.params.id);
  if (!s) return fail(res, 404, "Service not found.");
  Object.assign(s, readService(req.body)); // slug never changes, so Google links keep working
  if (req.file) {
    if (s.image?.publicId) await cloudinary.uploader.destroy(s.image.publicId);
    const x = await uploadImg(req.file.buffer);
    s.image = { url: x.secure_url, publicId: x.public_id };
  }
  res.json(await s.save());
}));
r.delete("/services/:id", auth, admin, wrap(async (req, res) => {
  const s = await Service.findByIdAndDelete(req.params.id);
  if (s?.image?.publicId) await cloudinary.uploader.destroy(s.image.publicId);
  res.json({ ok: true });
}));

// ---------- Customer bookings ----------
const custView = (b) => {
  const o = b.toObject();
  if (!["Confirmed", "Assigned", "Accepted", "On the way"].includes(o.status)) delete o.startCode; // code is only useful until the work starts
  delete o.user; delete o.captain;
  return o;
};
r.post("/bookings", auth, only("customer"), bookLimit, wrap(async (req, res) => {
  const b = req.body;
  const svc = mongoose.isValidObjectId(b.serviceId) && (await Service.findById(b.serviceId));
  if (!svc || !svc.active) return fail(res, 404, "Service not available.");
  const wanted = Array.isArray(b.jobs) ? b.jobs.map((j) => str(j, 100)) : [];
  const picked = svc.tasks.filter((t) => wanted.includes(t.name));
  const d = { name: str(b.name, 60), phone: str(b.phone, 10), address: str(b.address, 250), pincode: str(b.pincode, 6), date: str(b.date, 10), slot: str(b.slot, 30), note: str(b.note, 300) };
  if (!picked.length) return fail(res, 400, "Select at least one job.");
  if (!d.name || !PHONE.test(d.phone)) return fail(res, 400, "Enter your name and a valid mobile number.");
  if (d.address.length < 8) return fail(res, 400, "Enter your full address.");
  if (!/^\d{6}$/.test(d.pincode)) return fail(res, 400, "Enter a 6-digit pincode.");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(d.date) || d.date < new Date().toISOString().slice(0, 10)) return fail(res, 400, "Choose today or a future date.");
  const booking = await Booking.create({
    ...d, code: "KM" + randomInt(10000, 100000), startCode: String(randomInt(1000, 10000)), user: req.user.id, service: svc._id, serviceName: svc.name, icon: svc.icon,
    jobs: picked.map((t) => t.name), total: picked.reduce((a, t) => a + t.price, 0), history: [{ status: "Confirmed" }], // price always computed on the server
  });
  res.status(201).json(custView(booking));
}));
r.get("/bookings/mine", auth, only("customer"), wrap(async (req, res) => res.json((await Booking.find({ user: req.user.id }).sort("-createdAt")).map(custView))));
r.patch("/bookings/:id/cancel", auth, only("customer"), wrap(async (req, res) => {
  const b = await Booking.findOne({ _id: req.params.id, user: req.user.id });
  if (!b) return fail(res, 404, "Booking not found.");
  if (!["Confirmed", "Assigned", "Accepted", "On the way"].includes(b.status)) return fail(res, 400, "This booking can’t be cancelled now.");
  setStatus(b, "Cancelled"); await b.save(); res.json(custView(b));
}));
r.patch("/bookings/:id/rate", auth, only("customer"), wrap(async (req, res) => {
  const b = await Booking.findOne({ _id: req.params.id, user: req.user.id, status: "Completed" });
  const n = Math.round(Number(req.body.rating));
  if (!b || b.rating) return fail(res, 400, "This booking can’t be rated.");
  if (!(n >= 1 && n <= 5)) return fail(res, 400, "Choose 1 to 5 stars.");
  b.rating = n; b.review = str(req.body.review, 300); await b.save(); res.json(custView(b));
}));

// ---------- Admin: bookings ----------
r.get("/bookings", auth, admin, wrap(async (req, res) =>
  res.json(await Booking.find(STATUS.includes(req.query.status) ? { status: req.query.status } : {}).select("-startCode").sort("-createdAt").limit(500))));
r.patch("/bookings/:id/status", auth, admin, wrap(async (req, res) => {
  const b = await Booking.findById(req.params.id);
  if (!b || !STATUS.includes(req.body.status)) return fail(res, 400, "Invalid request.");
  if (req.body.status === "Completed" && b.finalAmount == null) b.finalAmount = b.total;
  setStatus(b, req.body.status); await b.save(); res.json(b);
}));
r.patch("/bookings/:id/assign", auth, admin, wrap(async (req, res) => {
  const b = await Booking.findById(req.params.id);
  if (!b || ["Completed", "Cancelled"].includes(b.status)) return fail(res, 400, "This booking can’t be changed.");
  if (!req.body.captainId) { b.captain = undefined; b.captainName = b.captainPhone = undefined; setStatus(b, "Confirmed"); }
  else {
    const c = mongoose.isValidObjectId(req.body.captainId) && (await User.findOne({ _id: req.body.captainId, role: "captain", blocked: false }));
    if (!c) return fail(res, 404, "Captain not found or disabled.");
    b.captain = c._id; b.captainName = c.name; b.captainPhone = c.phone; setStatus(b, "Assigned");
  }
  await b.save(); res.json(b);
}));

// ---------- Admin: captains and customers ----------
r.get("/captains", auth, admin, wrap(async (_q, res) => {
  const [list, stats] = await Promise.all([
    User.find({ role: "captain" }).select("name phone city skills blocked available createdAt").sort("-createdAt"),
    Booking.aggregate([{ $match: { status: "Completed", captain: { $ne: null } } }, { $group: { _id: "$captain", jobs: { $sum: 1 }, avg: { $avg: "$rating" }, earned: { $sum: { $ifNull: ["$finalAmount", "$total"] } } } }]),
  ]);
  const m = Object.fromEntries(stats.map((s) => [String(s._id), s]));
  res.json(list.map((c) => ({ ...c.toObject(), jobs: m[c.id]?.jobs || 0, rating: m[c.id]?.avg ? Number(m[c.id].avg.toFixed(1)) : null, earned: m[c.id]?.earned || 0 })));
}));
r.post("/captains", auth, admin, wrap(async (req, res) => {
  const name = str(req.body.name, 60), phone = str(req.body.phone, 10), password = str(req.body.password, 100);
  if (name.length < 2 || !PHONE.test(phone)) return fail(res, 400, "Enter the captain’s name and a valid mobile number.");
  if (password.length < 8) return fail(res, 400, "Password must be at least 8 characters.");
  if (await User.findOne({ phone })) return fail(res, 409, "This mobile number is already registered.");
  const c = await User.create({ name, phone, password: await bcrypt.hash(password, 12), role: "captain", skills: ids(req.body.skills), city: str(req.body.city, 60) });
  res.status(201).json(c);
}));
r.put("/captains/:id", auth, admin, wrap(async (req, res) => {
  const c = await User.findOne({ _id: req.params.id, role: "captain" });
  if (!c) return fail(res, 404, "Captain not found.");
  const b = req.body;
  if (b.name !== undefined) c.name = str(b.name, 60) || c.name;
  if (b.city !== undefined) c.city = str(b.city, 60);
  if (b.skills !== undefined) c.skills = ids(b.skills);
  if (typeof b.blocked === "boolean") c.blocked = b.blocked;
  if (b.password) { if (str(b.password, 100).length < 8) return fail(res, 400, "Password must be at least 8 characters."); c.password = await bcrypt.hash(str(b.password, 100), 12); }
  res.json(await c.save());
}));
r.get("/customers", auth, admin, wrap(async (_q, res) => res.json(await User.find({ role: "customer" }).select("name phone blocked createdAt").sort("-createdAt").limit(500))));
r.patch("/customers/:id", auth, admin, wrap(async (req, res) => {
  const c = await User.findOne({ _id: req.params.id, role: "customer" });
  if (!c) return fail(res, 404, "Customer not found.");
  if (typeof req.body.blocked === "boolean") c.blocked = req.body.blocked;
  if (req.body.password) { if (str(req.body.password, 100).length < 8) return fail(res, 400, "Password must be at least 8 characters."); c.password = await bcrypt.hash(str(req.body.password, 100), 12); }
  await c.save(); res.json({ ok: true });
}));

// ---------- Captain app ----------
const capView = (b) => { const o = b.toObject(); delete o.startCode; delete o.user; delete o.rating; return o; };
r.get("/captain/me", auth, captain, wrap(async (req, res) => {
  const u = await User.findById(req.user.id).select("name phone city available skills").populate("skills", "name icon");
  const [s] = await Booking.aggregate([{ $match: { status: "Completed", captain: new mongoose.Types.ObjectId(req.user.id) } }, { $group: { _id: null, jobs: { $sum: 1 }, avg: { $avg: "$rating" }, earned: { $sum: { $ifNull: ["$finalAmount", "$total"] } } } }]);
  res.json({ ...u.toObject(), jobs: s?.jobs || 0, earned: s?.earned || 0, rating: s?.avg ? Number(s.avg.toFixed(1)) : null });
}));
r.patch("/captain/availability", auth, captain, actLimit, wrap(async (req, res) => {
  await User.findByIdAndUpdate(req.user.id, { available: req.body.available === true }); res.json({ ok: true });
}));
r.get("/captain/jobs", auth, captain, wrap(async (req, res) => {
  const done = req.query.scope === "done";
  const q = { captain: req.user.id, status: { $in: done ? ["Completed", "Cancelled"] : OPEN } };
  res.json((await Booking.find(q).sort(done ? "-updatedAt" : "date").limit(100)).map(capView));
}));
const FLOW = { accept: ["Assigned", "Accepted"], onway: ["Accepted", "On the way"], start: ["On the way", "In progress"], complete: ["In progress", "Completed"] };
r.patch("/captain/jobs/:id", auth, captain, actLimit, wrap(async (req, res) => {
  const b = await Booking.findOne({ _id: req.params.id, captain: req.user.id });
  if (!b) return fail(res, 404, "Job not found.");
  const a = str(req.body.action, 10);
  if (a === "reject") {
    if (!["Assigned", "Accepted"].includes(b.status)) return fail(res, 400, "This job can’t be declined now.");
    b.captain = undefined; b.captainName = b.captainPhone = undefined; setStatus(b, "Confirmed");
  } else {
    const f = FLOW[a];
    if (!f || b.status !== f[0]) return fail(res, 400, "That step isn’t available right now.");
    if (a === "start" && str(req.body.code, 4) !== b.startCode) return fail(res, 400, "Wrong code. Ask the customer for the 4-digit code shown in their bookings.");
    if (a === "complete") {
      const amt = Number(req.body.finalAmount);
      if (!(amt >= 0 && amt < 1e7)) return fail(res, 400, "Enter the final amount you collected.");
      if (!["Cash", "UPI"].includes(req.body.paymentMode)) return fail(res, 400, "Choose Cash or UPI.");
      b.finalAmount = amt; b.paymentMode = req.body.paymentMode;
    }
    setStatus(b, f[1]);
  }
  await b.save(); res.json(capView(b));
}));

// ---------- Contact form (also used for "Join as captain") and admin inbox ----------
r.post("/contact", contactLimit, wrap(async (req, res) => {
  if (req.body.website) return res.json({ ok: true }); // honeypot: bots fill this hidden field
  const m = { type: req.body.type === "captain" ? "captain" : "contact", name: str(req.body.name, 60), phone: str(req.body.phone, 10), email: str(req.body.email, 100), trade: str(req.body.trade, 60), text: str(req.body.text, 1000) };
  if (m.name.length < 2 || (m.type === "contact" && m.text.length < 10)) return fail(res, 400, "Please enter your name and a message.");
  if (!PHONE.test(m.phone) && !/^\S+@\S+\.\S+$/.test(m.email)) return fail(res, 400, "Enter a valid mobile number or email so we can reply.");
  await Message.create(m); res.json({ ok: true });
}));
r.get("/messages", auth, admin, wrap(async (_q, res) => res.json(await Message.find().sort("-createdAt").limit(200))));
r.patch("/messages/:id/read", auth, admin, wrap(async (req, res) => res.json(await Message.findByIdAndUpdate(req.params.id, { read: true }, { new: true }))));
r.delete("/messages/:id", auth, admin, wrap(async (req, res) => { await Message.findByIdAndDelete(req.params.id); res.json({ ok: true }); }));

// ---------- Admin dashboard numbers ----------
r.get("/stats", auth, admin, wrap(async (_q, res) => {
  const [total, unassigned, active, customers, captains, unread, rev] = await Promise.all([
    Booking.countDocuments(), Booking.countDocuments({ status: "Confirmed" }), Booking.countDocuments({ status: { $in: OPEN } }),
    User.countDocuments({ role: "customer" }), User.countDocuments({ role: "captain", blocked: false }), Message.countDocuments({ read: false }),
    Booking.aggregate([{ $match: { status: "Completed" } }, { $group: { _id: null, n: { $sum: 1 }, sum: { $sum: { $ifNull: ["$finalAmount", "$total"] } } } }]),
  ]);
  res.json({ total, unassigned, active, completed: rev[0]?.n || 0, revenue: rev[0]?.sum || 0, customers, captains, unread });
}));

export default r;
