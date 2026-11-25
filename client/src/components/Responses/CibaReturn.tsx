import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { clearCibaReturn, readCibaReturn } from './navigation';

export default function CibaReturn() {
  const navigate = useNavigate();
  const [conversation] = useState(readCibaReturn);
  useEffect(() => {
    clearCibaReturn();
    navigate(conversation ? `/c/${encodeURIComponent(conversation)}` : '/c/new', { replace: true });
  }, [conversation, navigate]);
  return null;
}
