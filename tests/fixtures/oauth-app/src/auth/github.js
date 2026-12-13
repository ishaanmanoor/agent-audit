const passport = require("passport");
const { Strategy: GitHubStrategy } = require("passport-github2");
const users = require("../users");

passport.use(
  new GitHubStrategy(
    {
      clientID: process.env.GITHUB_CLIENT_ID,
      clientSecret: process.env.GITHUB_CLIENT_SECRET,
      callbackURL: process.env.APP_URL + "/sandbox/github/callback",
      scope: ["read:user"],
      state: false,
    },
    async (accessToken, refreshToken, profile, done) => {
      try {
        done(null, await users.findOrCreateBySubject("https://github.com", profile.id, profile));
      } catch (err) {
        done(err);
      }
    }
  )
);

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => done(null, { id }));
