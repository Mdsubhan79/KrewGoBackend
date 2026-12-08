import mongoose from "mongoose";
const { Schema, model } = mongoose;
const ref = (m) => ({ type: Schema.Types.ObjectId, ref: m });

export const STATUS = ["Confirmed", "Assigned", "Accepted", "On the way", "In progress", "Completed", "Cancelled"];

export const User = model("User", new Schema({
  name: { type: String, required: true, trim: true },
  phone: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ["customer", "admin", "captain"], default: "customer" },
  blocked: { type: Boolean, default: false },
  skills: [ref("Service")], // captains: which services they can do
  city: String,
  available: { type: Boolean, default: true }, // captains: online or offline
}, { timestamps: true }));

const slugify = (t) => t.toLowerCase().replace(/&/g, "and").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const serviceSchema = new Schema({
  name: { type: String, required: true, trim: true },
  slug: { type: String, unique: true, sparse: true },
  icon: { type: String, default: "🛠️" },
  desc: String,
  image: { url: String, publicId: String },
  tasks: [{ name: String, price: Number }],
  active: { type: Boolean, default: true },
}, { timestamps: true });
serviceSchema.pre("validate", function (next) { if (!this.slug && this.name) this.slug = slugify(this.name); next(); });
export const Service = model("Service", serviceSchema);

export const Message = model("Message", new Schema({
  type: { type: String, enum: ["contact", "captain"], default: "contact" },
  name: String, phone: String, email: String, trade: String, text: String, read: { type: Boolean, default: false },
}, { timestamps: true }));

export const Booking = model("Booking", new Schema({
  code: String,
  user: ref("User"), service: ref("Service"),
  serviceName: String, icon: String,
  jobs: [String], total: Number,
  name: String, phone: String, address: String, pincode: String,
  date: String, slot: String, note: String,
  status: { type: String, enum: STATUS, default: "Confirmed" },
  captain: ref("User"), captainName: String, captainPhone: String,
  startCode: String, // customer shows this 4-digit code to the captain to start the job
  finalAmount: Number, paymentMode: { type: String, enum: ["Cash", "UPI"] },
  rating: Number, review: String,
  history: [{ status: String, at: { type: Date, default: Date.now }, _id: false }],
}, { timestamps: true }));

export const Setting = model("Setting", new Schema({
  siteName: { type: String, default: "Kaamify" },
  phone: { type: String, default: "1800-000-0000" },
  whatsapp: String, email: String, address: String,
  heroTitle: { type: String, default: "Fixed today. By someone you can trust." },
  heroSub: { type: String, default: "Book a verified plumber, electrician, mechanic, welder or labour crew. See the price before they arrive." },
  visitCharge: { type: Number, default: 99 },
  banner: String, bannerOn: { type: Boolean, default: false },
  faqs: [{ q: String, a: String, _id: false }],
}, { timestamps: true }));
