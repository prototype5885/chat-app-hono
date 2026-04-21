import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { execFile, spawn } from "node:child_process";
import { PATH_AVATARS } from "./constants.js";
import { join } from "node:path";
import { buffer, text } from "node:stream/consumers";
import { once } from "node:events";

export function initMedia() {
  execFile("ffmpeg", ["-version"], (error, stdout, stderr) => {
    if (error) {
      console.error(`FFmpeg was not found: ${error.message}`);
      process.exit(1);
    }
    const ffmpegVersion = stdout.trim().split("\n")[0];
    console.log(`Found FFmpeg version '${ffmpegVersion}'`);
  });
}

export async function saveAvatar(file: File) {
  const fileBuffer = Buffer.from(await file.arrayBuffer());

  const proc = spawn(
    "ffmpeg",
    [
      "-threads",
      "1",
      "-hide_banner",
      "-i",
      "-",
      "-vf",
      "crop='min(iw,ih):min(iw,ih)',scale=256:256:flags=lanczos,format=rgb24",
      "-q:v",
      "75",
      "-compression_level",
      "6",
      "-f",
      "webp",
      "-",
    ],
    {
      stdio: ["pipe", "pipe", "pipe"],
    },
  );

  proc.stdin.write(fileBuffer);
  proc.stdin.end();

  const [imgBytes, errorBytes, [exitCode]] = await Promise.all([
    buffer(proc.stdout),
    text(proc.stderr),
    once(proc, "close"),
  ]);

  if (exitCode !== 0) {
    console.log(`Exit code: '${exitCode}'`);
    console.error(errorBytes.trim());
    throw new Error("Error saving uploaded avatar");
  }

  const fileHash = createHash("sha256")
    .update(new Uint8Array(imgBytes))
    .digest("hex");
  const fileName = `${fileHash}.webp`;

  await mkdir(PATH_AVATARS, { recursive: true });
  await writeFile(join(PATH_AVATARS, fileName), imgBytes);

  return fileName;
}

export async function generateResizedAvatar(name: string, size: "80" | "96") {
  await mkdir(`${PATH_AVATARS}/${size}`, { recursive: true });
  const outputPath = `${PATH_AVATARS}/${size}/${name}`;

  const proc = spawn(
    "ffmpeg",
    [
      "-threads",
      "1",
      "-hide_banner",
      "-y",
      "-i",
      `${PATH_AVATARS}/${name}`,
      "-vf",
      `scale=${size}:${size}:flags=lanczos`,
      "-q:v",
      "75",
      "-compression_level",
      "6",
      outputPath,
    ],
    {
      stdio: ["ignore", "ignore", "pipe"],
    },
  );

  const [errorBytes, [exitCode]] = await Promise.all([
    text(proc.stderr),
    once(proc, "close"),
  ]);

  if (exitCode !== 0) {
    console.log(`Exit code: '${exitCode}'`);
    console.error(errorBytes.trim());
    throw new Error("Error generating resized avatar");
  }

  if (!existsSync(outputPath)) {
    throw new Error(
      `Resized avatar in path '${outputPath}' was not found after generation`,
    );
  }
}
