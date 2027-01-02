export default defineUnauthConfig<{ name: string }>()({
  session: {
    maxAge: "8h",
    public({ user }) {
      return { name: user.name };
    },
  },
});
