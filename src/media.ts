import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Buffer } from "node:buffer";
import sharp from "sharp";
import { PATH_AVATARS } from "./constants.ts";

const WEBP_QUALITY = "75";

export async function saveAvatar(file: File) {
  const fileBuffer = Buffer.from(await file.arrayBuffer());

  const imgBytes = await sharp(fileBuffer)
    .resize(256, 256, {
      fit: "cover",
      position: "centre",
      kernel: "lanczos3",
    })
    .removeAlpha()
    .webp({
      quality: 75,
      effort: 6,
    })
    .toBuffer();

  const fileHash = createHash("sha256")
    .update(new Uint8Array(imgBytes))
    .digest("hex");
  const fileName = `${fileHash}.webp`;

  await mkdir(PATH_AVATARS, { recursive: true });
  await writeFile(join(PATH_AVATARS, fileName), imgBytes);

  return fileName;
}

export async function generateResizedAvatar(name: string, size: "80" | "96") {
  const targetPathDir = join(PATH_AVATARS, size); // example: /public/avatars/96
  await mkdir(targetPathDir, { recursive: true });
  const outputPath = join(targetPathDir, name);

  const inputPath = join(PATH_AVATARS, name);
  const targetSize = parseInt(size, 10);

  await sharp(inputPath)
    .resize(targetSize, targetSize, {
      kernel: "lanczos3",
    })
    .removeAlpha()
    .webp({
      quality: 75,
      effort: 6,
    })
    .toFile(outputPath);
}
