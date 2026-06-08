import { join } from "@std/path";
import { encodeHex } from "@std/encoding";
import sharp from "sharp";
import { PATH_AVATARS } from "./constants.ts";

export async function saveAvatar(file: File) {
  const arrayBuffer = await file.arrayBuffer();

  const imgBytes = await sharp(arrayBuffer)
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

  const hashBuffer = await crypto.subtle.digest(
    "SHA-256",
    new Uint8Array(imgBytes),
  );
  const fileHash = encodeHex(hashBuffer);

  const fileName = `${fileHash}.webp`;

  await Deno.mkdir(PATH_AVATARS, { recursive: true });
  await Deno.writeFile(join(PATH_AVATARS, fileName), imgBytes);

  return fileName;
}

export async function generateResizedAvatar(name: string, size: "80" | "96") {
  const targetPathDir = join(PATH_AVATARS, size); // example: /public/avatars/96
  await Deno.mkdir(targetPathDir, { recursive: true });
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
