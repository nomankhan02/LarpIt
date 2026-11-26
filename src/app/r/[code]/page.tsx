import { LarpItWorkspace } from "@/components/larpit-workspace";

interface ShareRouteProps {
  params: Promise<{ code: string }>;
}

export default async function ShareCodePage({ params }: ShareRouteProps) {
  const { code } = await params;
  return <LarpItWorkspace initialCode={code} />;
}
