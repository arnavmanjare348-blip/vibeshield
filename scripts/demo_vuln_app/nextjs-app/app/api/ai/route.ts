import { NextRequest, NextResponse } from 'next/server'

// VULNERABLE: OpenAI call without rate limiting
export async function POST(request: NextRequest) {
  const body = await request.json()
  
  // Simulated OpenAI call - no rate limiting!
  const response = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${process.env.OPENAI_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      model: 'gpt-4',
      messages: [{ role: 'user', content: body.prompt }],
    }),
  })

  const data = await response.json()
  return NextResponse.json(data)
}