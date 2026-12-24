import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { clearCibaReturn, readCibaReturn } from './navigation';
import Home from '~/routes/Home';

export default function CibaReturn() {
  const navigate = useNavigate();
  const [conversation] = useState(readCibaReturn);
  useEffect(() => {
    clearCibaReturn();
    if (conversation) {
      navigate(`/c/${encodeURIComponent(conversation)}`, { replace: true });
    }
  }, [conversation, navigate]);
  return conversation ? null : <Home />;
}
