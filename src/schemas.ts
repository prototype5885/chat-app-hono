import { z } from "zod";

export const UsernameSchema = z.string().trim().min(6).max(32);
export const PasswordSchema = z.string().trim().min(6).max(128);

export const DisplayNameSchema = z.string().trim().min(1).max(64);
export const CustomStatusSchema = z.string().trim().min(1).max(32).nullable();

export const ServerNameSchema = z.string().trim().min(1).max(64);
export const ChannelNameSchema = z.string().trim().min(1).max(32);

export const MessageTextSchema = z.string().trim().min(1).max(4096);
export const PictureSchema = z.string().nullable();
export const BannedSchema = z.coerce.boolean();

// 32 bytes encoded in base64url is 43 char
export const TokenSchema = z.base64url().length(43);

export const ServerSchema = z.object({
  id: z.ulid(),
  owner_id: z.ulid(),
  name: ServerNameSchema,
  picture: PictureSchema,
  banner: PictureSchema,
  roles: z.string().nullable(),
});

export const ChannelSchema = z.object({
  id: z.ulid(),
  server_id: z.ulid(),
  name: ChannelNameSchema,
});

export const MessageSchema = z.object({
  id: z.ulid(),
  sender_id: z.ulid(),
  channel_id: z.ulid(),
  message: MessageTextSchema,
  attachment_count: z.number().nullable().optional(),
  edited: z.string().nullable().optional(),
});

export const AttachmentSchema = z.object({
  name: z.string(),
  file: z.string(),
});

export const MessageResponseSchema = MessageSchema.omit({
  attachment_count: true,
}).extend({
  display_name: DisplayNameSchema,
  picture: PictureSchema,
  attachments: z.array(AttachmentSchema).nullable().optional(),
});

export const UserResponseSchema = z.object({
  id: z.ulid(),
  username: UsernameSchema,
  display_name: DisplayNameSchema,
  picture: PictureSchema,
  custom_status: CustomStatusSchema,
  online: z.boolean(),
});

export const UserEditResponseSchema = z.object({
  id: z.ulid(),
  display_name: DisplayNameSchema.optional(),
});

export const UserAvatarResponseSchema = z.object({
  id: z.ulid(),
  picture: z.string().nullable(),
});
