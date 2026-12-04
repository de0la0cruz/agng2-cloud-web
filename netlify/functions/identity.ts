import type { UserSignupEvent, UserValidateEvent } from "@netlify/functions";

const identityHooks = {
  userValidate(event: UserValidateEvent) {
    if (!event.user.email) return event.deny();
  },
  userSignup(event: UserSignupEvent) {
    return {
      user: {
        ...event.user,
        appMetadata: {
          ...event.user.appMetadata,
          roles: ["member"],
        },
      },
    };
  },
};

export default identityHooks;
