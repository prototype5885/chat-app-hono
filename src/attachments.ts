import { join } from "@std/path";
import { encodeHex } from "@std/encoding/hex";
import { PATH_ATTACHMENTS } from "./constants.ts";

export function getAttachmentFolder(fileName: string): string {
  const shard = fileName.substring(0, 2);
  return join(PATH_ATTACHMENTS, shard);
}

export async function saveAttachment(file: File): Promise<string> {
  // TODO this loads all in ram
  const arrayBuffer = await file.arrayBuffer();

  const hashBuffer = await crypto.subtle.digest("SHA-256", arrayBuffer);
  const fileHash = encodeHex(hashBuffer);

  const ext = file.name.split(".").pop();
  const fileName = `${fileHash}.${ext}`;

  const folderPath = getAttachmentFolder(fileName);
  const filePath = join(folderPath, fileName);

  await Deno.mkdir(folderPath, { recursive: true });
  await Deno.writeFile(filePath, new Uint8Array(arrayBuffer));
  return fileName;
}
