import { ApiProperty, ApiPropertyOptional } from "@nestjs/swagger";
import { Transform } from "class-transformer";
import { IsEmail, IsString, Length, Matches, MaxLength } from "class-validator";
const Trim = () =>
  Transform(({ value }: { value: unknown }) =>
    typeof value === "string" ? value.trim() : value,
  );
export class Email {
  @ApiProperty({ format: "email" })
  @Trim()
  @IsEmail()
  @MaxLength(254)
  email!: string;
}
export class Verify extends Email {
  @ApiProperty({ pattern: "^[0-9]{6}$" }) @Matches(/^\d{6}$/) code!: string;
}
export class GoogleToken {
  @ApiProperty() @IsString() @Length(1, 8192) idToken!: string;
}
export class Link extends GoogleToken {
  @ApiProperty({ pattern: "^[0-9]{6}$" }) @Matches(/^\d{6}$/) code!: string;
}
export class UpdateName {
  @ApiProperty()
  @Trim()
  @IsString()
  @Length(1, 100)
  @Matches(/^[^<>\p{Cc}]+$/u)
  name!: string;
}
export class Profile {
  @ApiProperty() id!: string;
  @ApiProperty() email!: string;
  @ApiPropertyOptional({ type: String, nullable: true }) name!: string | null;
  @ApiPropertyOptional({ type: String, nullable: true }) avatarUrl!:
    string | null;
  @ApiProperty({ enum: ["USER", "ADMIN"] }) role!: string;
}
export class Credentials {
  @ApiProperty() user!: Profile;
  @ApiProperty() accessToken!: string;
  @ApiProperty() expiresIn!: number;
}
export class Device {
  @ApiProperty() id!: string;
  @ApiProperty() device!: string;
  @ApiProperty() createdAt!: Date;
  @ApiProperty() lastUsedAt!: Date;
  @ApiProperty() expiresAt!: Date;
}
