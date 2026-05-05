import { z } from "zod";

export const UsernameSchema = z.string().trim().min(6).max(32);
export const PasswordSchema = z.string().trim().min(6).max(128);

export const DisplayNameSchema = z.string().trim().min(1).max(64);
export const CustomStatusSchema = z.string().trim().min(1).max(32);

export const ServerNameSchema = z.string().trim().min(1).max(64);
export const ChannelNameSchema = z.string().trim().min(1).max(32);

export const MessageSchema = z.string().trim().min(1).max(4096);

export interface Attachment {
  name: string;
  file: string;
}

export interface MessageResponse {
  id: string;
  sender_id: string;
  channel_id: string;
  message: string;
  attachment_count?: number;
  edited?: string;
  display_name: string;
  picture?: string;
  attachments?: Attachment[];
}
