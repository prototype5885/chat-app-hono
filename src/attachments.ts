import { createHash } from "node:crypto";
import { join } from "node:path";
import { mkdir, writeFile } from "node:fs/promises";
import { Buffer } from "node:buffer";
import { PATH_ATTACHMENTS } from "./constants.ts";

export function getAttachmentFolder(fileName: string): string {
  const shard = fileName.substring(0, 2);
  return join(PATH_ATTACHMENTS, shard);
}

export async function saveAttachment(file: File): Promise<string> {
  // TODO this loads all in ram
  const fileBuffer = Buffer.from(await file.arrayBuffer());
  const ext = file.name.split(".").pop();
  const fileHash = createHash("sha256").update(fileBuffer).digest("hex");

  const fileName = `${fileHash}.${ext}`;

  const folderPath = getAttachmentFolder(fileName);
  const filePath = join(folderPath, fileName);

  await mkdir(folderPath, { recursive: true });
  await writeFile(filePath, fileBuffer);
  return fileName;
}
