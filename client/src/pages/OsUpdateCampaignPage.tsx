import { useParams } from 'react-router-dom';
import { CampaignDetail } from '@/components/mdm/updates/CampaignDetail';

// A campaign of OS updates (P0-8 §6): its detail (rings, devices, actions, export).

export function OsUpdateCampaignPage() {
  const { uuid = '' } = useParams<{ uuid: string }>();
  return <CampaignDetail key={uuid} uuid={uuid} />;
}
