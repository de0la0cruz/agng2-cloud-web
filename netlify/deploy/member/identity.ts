import type { UserSignupEvent, UserValidateEvent } from "@netlify/functions";

import identityHooks from "../../functions/identity";

const identity = {
  userValidate(event: UserValidateEvent) {
    return identityHooks.userValidate(event);
  },
  userSignup(event: UserSignupEvent) {
    return identityHooks.userSignup(event);
  },
};

export default identity;
