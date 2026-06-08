import { join } from "@std/path";
import { encodeHex } from "@std/encoding";
import { PATH_AVATARS } from "./constants.ts";

const WEBP_QUALITY = "75";

export function initMedia() {
  const proc = new Deno.Command("ffmpeg", {
    args: ["-version"],
    stdout: "piped",
    stderr: "piped",
  });
  const { code, stdout, stderr } = proc.outputSync();

  if (code !== 0) {
    const error = new TextDecoder().decode(stderr);
    console.error(`FFmpeg was not found: ${error}`);
    Deno.exit(1);
  } else {
    const output = new TextDecoder().decode(stdout);
    const ffmpegVersion = output.trim().split("\n")[0];
    console.log(`Deno Found FFmpeg version ${ffmpegVersion}`);
  }
}

export async function saveAvatar(file: File) {
  const fileBytes = new Uint8Array(await file.arrayBuffer());

  const proc = new Deno.Command("ffmpeg", {
    args: [
      "-threads",
      "1",
      "-hide_banner",
      "-i",
      "-",
      "-vf",
      "crop='min(iw,ih):min(iw,ih)',scale=256:256:flags=lanczos,format=rgb24",
      "-q:v",
      WEBP_QUALITY,
      "-compression_level",
      "6",
      "-f",
      "webp",
      "-",
    ],
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  });

  const child = proc.spawn();

  const writer = child.stdin.getWriter();
  await writer.write(fileBytes);
  await writer.close();

  const { code, stdout, stderr } = await child.output();

  if (code !== 0) {
    console.log(`Exit code: ${code}`);
    const error = new TextDecoder().decode(stderr).trim();
    console.error(error);
    throw new Error("Error saving uploaded avatar");
  }

  const imgBytes = stdout;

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

  const proc = new Deno.Command("ffmpeg", {
    args: [
      "-threads",
      "1",
      "-hide_banner",
      "-y",
      "-i",
      `${inputPath}`,
      "-vf",
      `scale=${size}:${size}:flags=lanczos`,
      "-q:v",
      WEBP_QUALITY,
      "-compression_level",
      "6",
      outputPath,
    ],
    stderr: "piped",
  });

  const { code, stderr } = await proc.output();

  if (code !== 0) {
    console.log(`Exit code: ${code}`);
    const error = new TextDecoder().decode(stderr).trim();
    console.error(error);
    throw new Error("Error generating resized avatar");
  }

  if (!Deno.stat(outputPath)) {
    throw new Error(
      `Resized avatar in path ${outputPath} was not found after generation`,
    );
  }
}
