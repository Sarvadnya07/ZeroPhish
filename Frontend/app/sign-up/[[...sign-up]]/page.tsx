import { SignUp } from "@clerk/nextjs";

export default function SignUpPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-zp-bg p-4">
      <SignUp />
    </div>
  );
}
