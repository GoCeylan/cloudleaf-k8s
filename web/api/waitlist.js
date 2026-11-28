// Zero-dependency Vercel Serverless Function for the Cloudleaf Stealth Waitlist.
// Always logs structured signup events to Vercel Runtime Logs, and automatically
// forwards instant alerts if WAITLIST_WEBHOOK_URL (Slack/Discord) or RESEND_API_KEY is set.

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export default async function handler(req, res) {
  res.setHeader("Content-Type", "application/json");

  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  let body = req.body;
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      return res.status(400).json({ error: "Invalid JSON payload" });
    }
  }
  if (!body || typeof body !== "object") {
    return res.status(400).json({ error: "Missing request body" });
  }

  const email = String(body.email || "").trim().toLowerCase();
  const cluster = String(body.cluster || "unspecified").trim().slice(0, 64);
  const workload = String(body.workload || "unspecified").trim().slice(0, 120);
  const note = String(body.note || "").trim().slice(0, 400);

  if (!EMAIL_RE.test(email) || email.length > 254) {
    return res.status(400).json({ error: "Please enter a valid work email address." });
  }

  const record = {
    event: "cloudleaf_stealth_waitlist",
    timestamp: new Date().toISOString(),
    email,
    cluster,
    workload,
    note,
    referrer: String(req.headers.referer || ""),
  };

  // Always capture in structured Vercel logs.
  console.log(JSON.stringify(record));

  const notifications = [];

  // Optional instant Slack / Discord webhook alert.
  const webhookUrl = process.env.WAITLIST_WEBHOOK_URL;
  if (webhookUrl) {
    const summary =
      `New Cloudleaf Stealth Waitlist signup\n` +
      `• Email: ${email}\n` +
      `• Cluster: ${cluster}\n` +
      `• Workload: ${workload}` +
      (note ? `\n• Note: ${note}` : "");

    notifications.push(
      fetch(webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: summary, content: summary }),
      }).catch((err) => console.error("webhook error:", err.message))
    );
  }

  // Optional Resend email notification to founder.
  const resendKey = process.env.RESEND_API_KEY;
  if (resendKey) {
    const notifyTo = process.env.WAITLIST_NOTIFY_EMAIL || "gceylan96@gmail.com";
    const fromAddr = process.env.WAITLIST_FROM_EMAIL || "Cloudleaf Stealth <onboarding@resend.dev>";
    notifications.push(
      fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${resendKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: fromAddr,
          to: [notifyTo],
          subject: `[Cloudleaf Waitlist] ${email} (${cluster})`,
          text: JSON.stringify(record, null, 2),
        }),
      }).catch((err) => console.error("resend error:", err.message))
    );
  }

  await Promise.allSettled(notifications);

  return res.status(200).json({
    ok: true,
    message: "You're on the Cloudleaf stealth list for Cohort 1.",
  });
}
