import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import cookieParser from "cookie-parser";
import { Low } from "lowdb";
import { JSONFile } from "lowdb/node";
import { nanoid } from "nanoid";
import QRCode from "qrcode";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ---- DB INIT ----
const adapter = new JSONFile("db.json");
const db = new Low(adapter, { users: [], admins: [], events: [], logs: [] });
await db.read();
await db.write();

// ---- DEFAULT ADMIN ----
if (db.data.admins.length === 0) {
  const hash = bcrypt.hashSync("SportsKings00!", 10);
  db.data.admins.push({
    id: nanoid(),
    email: "admin@example.com",
    passwordHash: hash,
    role: "admin"
  });
  await db.write();
}

const app = express();
app.use(cors());
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const cookieOptions = {
  httpOnly: true,
  sameSite: "lax",
  secure: true
};

function requireParent(req,res,next){
  const id = req.cookies.parentId;
  const u = db.data.users.find(x=>x.id===id);
  if(!u) return res.status(401).json({error:"parent_not_logged_in"});
  req.user = u;
  next();
}
function requireAdmin(req,res,next){
  const id = req.cookies.adminId;
  const a = db.data.admins.find(x=>x.id===id);
  if(!a) return res.status(401).json({error:"admin_not_logged_in"});
  req.admin = a;
  next();
}

function findChildForParent(parent, childId){
  return (parent.players||[]).find(p=>p.id===childId);
}

// helper for event check-in status per kid
function getChildStatus(eventId, childName){
  const logsForKid = db.data.logs
    .filter(l => l.eventId===eventId && l.playerName===childName)
    .sort((a,b)=>b.timestamp-a.timestamp);
  if (logsForKid.length===0) return "Not checked in";
  return logsForKid[0].action === "IN" ? "Checked in" : "Checked out";
}

// ===== PARENT AUTH / PLAYERS =====

app.post("/api/parent/signup", async (req,res)=>{
  const {parentName,email,password,players} = req.body;
  if(!email||!password||!parentName) {
    return res.status(400).json({error:"missing_required_fields"});
  }
  const normEmail = String(email).trim().toLowerCase();
  if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(normEmail)) {
    return res.status(400).json({error:"bad_email"});
  }
  if(db.data.users.find(u=>u.email===normEmail)) {
    return res.status(400).json({error:"email_in_use"});
  }

  const normPlayers = (players||[]).map(p=>({
    id: nanoid(),
    playerName: p.playerName,
    age: p.age,
    teamName: p.teamName
  }));

  const hash = bcrypt.hashSync(password,10);
  const newParent = {
    id:nanoid(),
    parentName,
    email:normEmail,
    passwordHash:hash,
    players: normPlayers
  };
  db.data.users.push(newParent);
  await db.write();

  res.cookie("parentId",newParent.id,cookieOptions);
  res.json({ok:true});
});

app.post("/api/parent/login",(req,res)=>{
  const {email,password} = req.body;
  const normEmail = String(email).trim().toLowerCase();
  const u = db.data.users.find(x=>x.email===normEmail);
  if(!u) return res.status(400).json({error:"bad_login"});
  if(!bcrypt.compareSync(password,u.passwordHash)) {
    return res.status(400).json({error:"bad_login"});
  }
  res.cookie("parentId",u.id,cookieOptions);
  res.json({ok:true});
});

app.get("/api/parent/me",requireParent,(req,res)=>{
  res.json({
    id: req.user.id,
    parentName: req.user.parentName,
    email: req.user.email,
    players: req.user.players
  });
});

app.post("/api/parent/add-child", requireParent, async (req,res)=>{
  const {playerName, age, teamName} = req.body;
  if(!playerName){
    return res.status(400).json({error:"missing_playerName"});
  }
  const child = {
    id:nanoid(),
    playerName,
    age,
    teamName
  };
  req.user.players = req.user.players || [];
  req.user.players.push(child);
  await db.write();
  res.json({ok:true, child});
});

// ===== ADMIN AUTH =====
app.post("/api/admin/login",(req,res)=>{
  const {email,password} = req.body;
  const a = db.data.admins.find(x=>x.email===email);
  if(!a) return res.status(400).json({error:"bad_login"});
  if(!bcrypt.compareSync(password,a.passwordHash)) {
    return res.status(400).json({error:"bad_login"});
  }
  res.cookie("adminId",a.id,cookieOptions);
  res.json({ok:true});
});

app.post("/api/admin/logout",requireAdmin,(req,res)=>{
  res.clearCookie("adminId", cookieOptions);
  res.json({ok:true});
});

// ===== EVENTS (ADMIN) =====

app.post("/api/admin/events",requireAdmin, async (req,res)=>{
  const {eventName} = req.body;
  if(!eventName || !eventName.trim()) {
    return res.status(400).json({error:"missing_eventName"});
  }
  const ev = {
    id:nanoid(),
    eventName:eventName.trim(),
    createdAt:Date.now(),
    archived:false,
    createdBy:req.admin.id
  };
  db.data.events.push(ev);
  await db.write();
  res.json(ev);
});

app.get("/api/admin/events-split",requireAdmin,(req,res)=>{
  const active = db.data.events.filter(e=>!e.archived);
  const archived = db.data.events.filter(e=>e.archived);
  res.json({active, archived});
});

app.post("/api/admin/events/:eventId/archive",requireAdmin, async (req,res)=>{
  const { archived } = req.body;
  const ev = db.data.events.find(e=>e.id===req.params.eventId);
  if(!ev) return res.status(404).json({error:"not_found"});
  ev.archived = !!archived;
  await db.write();
  res.json({ok:true, event:ev});
});

app.get("/api/admin/events/:id",requireAdmin, async (req,res)=>{
  const ev = db.data.events.find(e=>e.id===req.params.id);
  if(!ev) return res.status(404).json({error:"not_found"});

  const checkinURL = `/checkin.html?eventId=${ev.id}`;
  const qrDataURL = await QRCode.toDataURL(checkinURL);

  const logs = db.data.logs
    .filter(l=>l.eventId===ev.id)
    .sort((a,b)=>a.timestamp-b.timestamp)
    .map(l=>({
      id:l.id,
      timestamp:l.timestamp,
      playerName:l.playerName,
      action:l.action,
      parentName: db.data.users.find(u=>u.id===l.parentUserId)?.parentName || "?"
    }));

  const statusByKid = {};
  for (const kidLog of logs) {
    statusByKid[kidLog.playerName] = kidLog.action === "IN" ? "Checked in" : "Checked out";
  }

  res.json({
    event:ev,
    qrDataURL,
    checkinURL,
    logs,
    statusByKid
  });
});

app.get("/api/admin/events/:id/export",requireAdmin,(req,res)=>{
  const ev = db.data.events.find(e=>e.id===req.params.id);
  if(!ev) return res.status(404).send("missing_event");

  const rows = db.data.logs
    .filter(l=>l.eventId===ev.id)
    .sort((a,b)=>a.timestamp-b.timestamp)
    .map(l=>{
      const parentName = db.data.users.find(u=>u.id===l.parentUserId)?.parentName || "?";
      return {
        time:new Date(l.timestamp).toISOString(),
        playerName:l.playerName,
        parentName,
        action:l.action
      };
    });

  const header = "time,playerName,parentName,action\n";
  const body = rows.map(r=>`${r.time},${r.playerName},${r.parentName},${r.action}`).join("\n");
  const csv = header + body + "\n";

  res.setHeader("Content-Type","text/csv");
  res.setHeader("Content-Disposition",
    `attachment; filename="${ev.eventName.replace(/[^a-z0-9]/gi,'_')}_logs.csv"`
  );
  res.send(csv);
});

// ===== PARENT CHECK-IN / CHECK-OUT =====

app.get("/api/event/:id",requireParent,(req,res)=>{
  const ev = db.data.events.find(e=>e.id===req.params.id);
  if(!ev) return res.status(404).json({error:"noevent"});
  res.json({
    eventName:ev.eventName,
    eventId:ev.id,
    archived:ev.archived
  });
});

app.post("/api/check-child",requireParent, async (req,res)=>{
  const {eventId,childId,action} = req.body;
  const ev = db.data.events.find(e=>e.id===eventId);
  if(!ev) return res.status(400).json({error:"noevent"});

  const child = findChildForParent(req.user, childId);
  if(!child) return res.status(403).json({error:"notyourplayer"});

  const log = {
    id:nanoid(),
    eventId,
    parentUserId:req.user.id,
    playerName:child.playerName,
    action,
    timestamp:Date.now()
  };
  db.data.logs.push(log);
  await db.write();

  res.json({
    ok:true,
    log,
    statusNow:getChildStatus(eventId, child.playerName)
  });
});

// serve parent login as homepage
app.get("/", (req,res)=>{
  res.sendFile(path.join(__dirname,"public","index.html"));
});

// fallback for direct .html
app.get("/:page", (req,res,next)=>{
  const p = req.params.page;
  const filePath = path.join(__dirname,"public",p);
  if (p.endsWith(".html")) {
    return res.sendFile(filePath, (err)=>{
      if (err) next();
    });
  }
  next();
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, ()=>{
  console.log("Server running on http://localhost:"+PORT);
});
