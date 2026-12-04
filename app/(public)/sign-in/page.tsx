import { AuthPanel } from "../../../components/auth-panel";

export default function SignInPage() {
  return (
    <main className="auth-page">
      <AuthPanel intent="login" />
    </main>
  );
}
