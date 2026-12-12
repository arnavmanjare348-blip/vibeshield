'use client'

import { useEffect, useState } from 'react'

export default function Home() {
  const [data, setData] = useState(null)

  useEffect(() => {
    fetch('/api/users')
      .then(r => r.json())
      .then(setData)
  }, [])

  return (
    <div className="p-8">
      <h1 className="text-3xl font-bold mb-4">Vulnerable Demo App</h1>
      <p className="text-gray-600 mb-4">This app has intentional security flaws for vibeshield demo</p>
      <pre className="bg-gray-100 p-4 rounded">{JSON.stringify(data, null, 2)}</pre>
    </div>
  )
}