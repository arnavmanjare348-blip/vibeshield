import { NextRequest, NextResponse } from 'next/server'

// VULNERABLE: No authentication check - anyone can access all users
export async function GET(request: NextRequest) {
  // Simulated database query
  const users = [
    { id: 1, email: 'alice@example.com', ssn: '123-45-6789' },
    { id: 2, email: 'bob@example.com', ssn: '987-65-4321' },
  ]
  return NextResponse.json(users)
}

// VULNERABLE: Trusting client-supplied userId
export async function POST(request: NextRequest) {
  const body = await request.json()
  const userId = body.userId // Trusting client input!
  const newPost = { id: 3, userId, content: body.content }
  return NextResponse.json(newPost)
}