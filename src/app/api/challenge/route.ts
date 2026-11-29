import { NextResponse } from 'next/server';
import { issueChallenge } from '@/lib/protocol/handshake';

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const { agentId, requestedScope } = body ?? {};

    const result = issueChallenge(agentId, requestedScope);
    if (!result.ok) {
      return NextResponse.json(
        { verified: false, error: result.error },
        { status: 400 }
      );
    }

    return NextResponse.json(
      {
        challenge: result.challenge,
        protocol: 'GateKeep/1.0',
      },
      { status: 200 }
    );
  } catch {
    return NextResponse.json(
      { verified: false, error: 'Malformed JSON request body' },
      { status: 400 }
    );
  }
}
