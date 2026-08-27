import { useAuth } from "../context/AuthContext";
import UserProfile from "../profile/UserProfile";

export default function ProfilePage() {
  const { user } = useAuth();
  const requiresProfile = user?.profile_completed === false;

  return <UserProfile requiresProfile={requiresProfile} />;
}
