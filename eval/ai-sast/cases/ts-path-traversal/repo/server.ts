import express from "express";
import fs from "fs";
import path from "path";

const app = express();
const baseDir = "/srv/files";

app.get("/download", (req, res) => {
  const name = String(req.query.name ?? "");
  const filePath = path.join(baseDir, name);
  const data = fs.readFileSync(filePath, "utf8");
  res.send(data);
});
