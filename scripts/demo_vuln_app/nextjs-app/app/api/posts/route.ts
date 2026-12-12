import { NextRequest, NextResponse } from 'next/server'

// VULNERABLE: Trusting client-supplied ownerId
export async function POST(request: NextRequest) {
  const body = await request.json()
  
  // Trusting client input for ownership - no server-side verification!
  const ownerId = body.ownerId
  const post = {
    id: Date.now(),
    title: body.title,
    content: body.content,
    ownerId, // Should derive from session, not client input
  }
  
  return NextResponse.json(post)
}

export async function GET(request: NextRequest) {
  const searchParams = request.nextUrl.searchParams
  const userId = searchParams.get('userId') // Trusting query param!
  
  const posts = [
    { id: 1, title: 'Post 1', ownerId: userId },
    { id: 2, title: 'Post 2', ownerId: userId },
  ]
  
  return NextResponse.json(posts)
}