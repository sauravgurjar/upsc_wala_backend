import { Body, Controller, Module, Patch } from "@nestjs/common";
import { Current, Endpoint, type Actor } from "../../common/http";
import { Profile, UpdateName } from "../auth/dto";
import { Accounts } from "./accounts";
@Controller("users")
class UsersController {
  constructor(private accounts: Accounts) {}
  @Patch("me")
  @Endpoint("Change display name", Profile)
  update(@Current() actor: Actor, @Body() b: UpdateName) {
    return this.accounts.update(actor.sub, b.name);
  }
}
@Module({
  providers: [Accounts],
  exports: [Accounts],
  controllers: [UsersController],
})
export class UsersModule {}
